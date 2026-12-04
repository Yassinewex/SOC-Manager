"""Analyse de fichiers PCAP / PCAPNG de laboratoire (Module 5) — bibliothèque standard uniquement."""

import ipaddress
import re
import struct
from collections import defaultdict
from datetime import datetime, timedelta

MAX_PAQUETS = 500_000
MAX_FLUX = 5_000
SEUIL_BALAYAGE_PORTS = 15
SEUIL_BALAYAGE_HOTES = 10

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp",
    80: "http", 110: "pop3", 123: "ntp", 135: "msrpc", 137: "netbios", 139: "netbios", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 514: "syslog", 587: "smtp",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    9200: "elasticsearch", 27017: "mongodb",
}
CLAIR = {21: "FTP", 23: "Telnet"}
PORTS_ATTAQUE = {4444, 31337, 1337, 12345, 5555}

TCP, UDP, ICMP = 6, 17, 1


class PcapErreur(Exception):
    pass


def lire_paquets(data):
    if len(data) < 24:
        raise PcapErreur("Fichier trop court : ce n'est pas une capture PCAP.")
    debut = data[:4]
    if debut == b"\x0a\x0d\x0d\x0a":
        return "pcapng", _lire_pcapng(data)
    formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
               b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if debut not in formats:
        raise PcapErreur("Format non reconnu (attendu : PCAP ou PCAPNG).")
    ordre, unite = formats[debut]
    return "pcap", _lire_pcap(data, ordre, unite)


def _horodatage(secondes):
    try:
        return datetime(1970, 1, 1) + timedelta(seconds=secondes)
    except (OverflowError, ValueError):
        return None


def _lire_pcap(data, ordre, unite):
    liaison = struct.unpack(ordre + "I", data[20:24])[0]
    pos, n = 24, len(data)
    while pos + 16 <= n:
        sec, frac, incl, _orig = struct.unpack(ordre + "IIII", data[pos:pos + 16])
        pos += 16
        if incl > 262144 or pos + incl > n:
            return
        dt = _horodatage(sec + frac * unite)
        if dt:
            yield dt, liaison, data[pos:pos + incl]
        pos += incl


def _lire_pcapng(data):
    ordre, interfaces, pos, n = "<", [], 0, len(data)
    while pos + 12 <= n:
        type_bloc = struct.unpack(ordre + "I", data[pos:pos + 4])[0]
        if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
            marque = data[pos + 8:pos + 12]
            ordre = "<" if marque == b"\x4d\x3c\x2b\x1a" else ">"
            type_bloc = 0x0A0D0D0A
            interfaces = []
        longueur = struct.unpack(ordre + "I", data[pos + 4:pos + 8])[0]
        if longueur < 12 or pos + longueur > n:
            return
        corps = data[pos + 8:pos + longueur - 4]
        if type_bloc == 1 and len(corps) >= 8:
            liaison = struct.unpack(ordre + "H", corps[0:2])[0]
            unite = 1e-6
            opts, p = corps[8:], 0
            while p + 4 <= len(opts):
                code, ln = struct.unpack(ordre + "HH", opts[p:p + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = opts[p + 4]
                    unite = 10.0 ** -(v & 0x7F) if not v & 0x80 else 2.0 ** -(v & 0x7F)
                p += 4 + ((ln + 3) & ~3)
            interfaces.append((liaison, unite))
        elif type_bloc == 6 and len(corps) >= 20:
            iid, hi, lo, cap, _orig = struct.unpack(ordre + "IIIII", corps[:20])
            if iid < len(interfaces) and 20 + cap <= len(corps):
                liaison, unite = interfaces[iid]
                dt = _horodatage(((hi << 32) | lo) * unite)
                if dt:
                    yield dt, liaison, corps[20:20 + cap]
        pos += longueur


def _couche_ip(liaison, p):
    if liaison == 1 and len(p) >= 14:
        t, off = struct.unpack(">H", p[12:14])[0], 14
        while t in (0x8100, 0x88A8) and len(p) >= off + 4:
            t, off = struct.unpack(">H", p[off + 2:off + 4])[0], off + 4
        return t, p[off:]
    if liaison == 113 and len(p) >= 16:
        return struct.unpack(">H", p[14:16])[0], p[16:]
    if liaison == 101 and p:
        v = p[0] >> 4
        return (0x0800 if v == 4 else 0x86DD if v == 6 else None), p
    if liaison == 0 and len(p) >= 4:
        return {2: 0x0800, 24: 0x86DD, 28: 0x86DD, 30: 0x86DD}.get(struct.unpack("<I", p[:4])[0]), p[4:]
    return None, None


def _decoder_ip(ethertype, p):
    try:
        if ethertype == 0x0800 and len(p) >= 20:
            ihl = (p[0] & 0x0F) * 4
            if ihl < 20 or len(p) < ihl:
                return None
            total = struct.unpack(">H", p[2:4])[0] or len(p)
            frag = struct.unpack(">H", p[6:8])[0] & 0x1FFF
            src, dst = str(ipaddress.IPv4Address(p[12:16])), str(ipaddress.IPv4Address(p[16:20]))
            return p[9], src, dst, (b"" if frag else p[ihl:total]), total
        if ethertype == 0x86DD and len(p) >= 40:
            nh, off = p[6], 40
            for _ in range(4):
                if nh in (0, 43, 60) and len(p) >= off + 8:
                    nh, off = p[off], off + (p[off + 1] + 1) * 8
                else:
                    break
            if nh == 44:
                return None
            src, dst = str(ipaddress.IPv6Address(p[8:24])), str(ipaddress.IPv6Address(p[24:40]))
            return (ICMP if nh == 58 else nh), src, dst, p[off:], len(p)
    except (ValueError, struct.error):
        return None
    return None


def _nom_dns(payload):
    if len(payload) < 13 or payload[2] & 0x80 or struct.unpack(">H", payload[4:6])[0] < 1:
        return None
    labels, i = [], 12
    while i < len(payload):
        ln = payload[i]
        if ln == 0:
            break
        if ln & 0xC0 or i + 1 + ln > len(payload):
            return None
        labels.append(payload[i + 1:i + 1 + ln].decode("ascii", "replace"))
        i += 1 + ln
    nom = ".".join(labels).lower()
    return nom if nom and re.fullmatch(r"[a-z0-9._-]+", nom) else None


RE_HOTE = re.compile(rb"\r\nHost:\s*([A-Za-z0-9.:_-]{1,100})", re.I)
METHODES = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")


def _cote_serveur(sport, dport):
    if dport in SERVICES and sport not in SERVICES:
        return "dst"
    if sport in SERVICES and dport not in SERVICES:
        return "src"
    return "dst" if dport <= sport else "src"


def analyser(data):
    fmt, paquets = lire_paquets(data)
    flux, protos = {}, defaultdict(int)
    nb = octets = 0
    debut = fin = None
    remarques = []
    for dt, liaison, brut in paquets:
        if nb >= MAX_PAQUETS:
            remarques.append(f"Analyse limitée aux {MAX_PAQUETS} premiers paquets.")
            break
        nb += 1
        octets += len(brut)
        debut, fin = (dt if debut is None else min(debut, dt)), (dt if fin is None else max(fin, dt))
        ethertype, charge = _couche_ip(liaison, brut)
        if ethertype == 0x0806:
            protos["ARP"] += 1
            continue
        ip = _decoder_ip(ethertype, charge) if charge is not None else None
        if not ip:
            protos["autre"] += 1
            continue
        proto, src, dst, l4, longueur = ip
        sport = dport = None
        syn = False
        charge_app = b""
        if proto == TCP and len(l4) >= 20:
            sport, dport = struct.unpack(">HH", l4[:4])
            flags, off = l4[13], (l4[12] >> 4) * 4
            syn = bool(flags & 0x02 and not flags & 0x10)
            charge_app, nom = l4[off:], "TCP"
        elif proto == UDP and len(l4) >= 8:
            sport, dport = struct.unpack(">HH", l4[:4])
            charge_app, nom = l4[8:], "UDP"
        elif proto == ICMP:
            nom = "ICMP"
        else:
            protos["autre"] += 1
            continue
        protos[nom] += 1
        if sport is None:
            cle, client, serveur, pc, ps, vers_serveur = (nom, src, dst, None), src, dst, None, None, True
        else:
            cote = _cote_serveur(sport, dport)
            vers_serveur = cote == "dst"
            client, serveur = (src, dst) if vers_serveur else (dst, src)
            pc, ps = (sport, dport) if vers_serveur else (dport, sport)
            cle = (nom, client, serveur, ps)
        f = flux.get(cle)
        if f is None:
            if len(flux) >= MAX_FLUX:
                msg = f"Plus de {MAX_FLUX} flux : les suivants sont ignorés."
                if msg not in remarques:
                    remarques.append(msg)
                continue
            f = flux[cle] = dict(protocole=nom, ip_src=client, ip_dst=serveur, port_src=pc, port_dst=ps,
                                 service=(SERVICES.get(ps) if ps else None) or ("icmp" if nom == "ICMP" else None),
                                 nb_paquets=0, nb_octets=0, premier=dt, dernier=dt, noms=[],
                                 syn=0, reponses=0, suspect=False, motifs=[])
        f["nb_paquets"] += 1
        f["nb_octets"] += longueur
        f["premier"], f["dernier"] = min(f["premier"], dt), max(f["dernier"], dt)
        if not vers_serveur:
            f["reponses"] += 1
        elif syn:
            f["syn"] += 1
        if charge_app and vers_serveur:
            nom_vu = None
            if nom == "UDP" and ps == 53:
                nom_vu = _nom_dns(charge_app)
                if nom_vu and len(nom_vu) > 60:
                    _motif(f, "Nom DNS très long (> 60 caractères) : possible tunnel DNS")
            elif nom == "TCP" and charge_app.startswith(METHODES):
                m = RE_HOTE.search(charge_app[:600])
                nom_vu = m.group(1).decode("ascii", "replace").lower() if m else None
            if nom_vu and nom_vu not in f["noms"] and len(f["noms"]) < 5:
                f["noms"].append(nom_vu)
    if nb == 0:
        raise PcapErreur("Aucun paquet lisible dans ce fichier.")
    liste = list(flux.values())
    _marquer_suspects(liste)
    for f in liste:
        f["details"] = ", ".join(f.pop("noms"))[:300] or None
        f["motif"] = " ; ".join(f.pop("motifs"))[:300] or None
        f.pop("syn"), f.pop("reponses")
    liste.sort(key=lambda f: (not f["suspect"], -f["nb_paquets"]))
    resume = dict(format=fmt, nb_paquets=nb, nb_octets=octets, debut=debut, fin=fin,
                  protocoles=dict(protos), nb_flux=len(liste),
                  nb_flux_suspects=sum(1 for f in liste if f["suspect"]),
                  remarque=" ".join(remarques) or None)
    return dict(resume=resume, flux=liste)


def _motif(f, texte):
    f["suspect"] = True
    if texte not in f["motifs"]:
        f["motifs"].append(texte)


def _marquer_suspects(flux):
    ports_par_cible, hotes_par_port = defaultdict(set), defaultdict(set)
    for f in flux:
        if f["port_dst"] is not None and f["protocole"] in ("TCP", "UDP"):
            ports_par_cible[(f["ip_src"], f["ip_dst"], f["protocole"])].add(f["port_dst"])
            hotes_par_port[(f["ip_src"], f["protocole"], f["port_dst"])].add(f["ip_dst"])
    for f in flux:
        if f["protocole"] in ("TCP", "UDP") and f["port_dst"] is not None:
            n = len(ports_par_cible[(f["ip_src"], f["ip_dst"], f["protocole"])])
            if n >= SEUIL_BALAYAGE_PORTS:
                _motif(f, f"Balayage de ports : {f['ip_src']} a contacté {n} ports de {f['ip_dst']}")
            h = len(hotes_par_port[(f["ip_src"], f["protocole"], f["port_dst"])])
            if h >= SEUIL_BALAYAGE_HOTES:
                _motif(f, f"Balayage de machines : {f['ip_src']} a contacté {h} machines sur le port {f['port_dst']}")
            if f["protocole"] == "TCP" and f["syn"] and not f["reponses"] and f["motifs"]:
                f["motifs"].append("SYN sans réponse")
            if f["port_dst"] in CLAIR:
                _motif(f, f"Protocole non chiffré ({CLAIR[f['port_dst']]})")
            if f["port_dst"] in PORTS_ATTAQUE:
                _motif(f, f"Port {f['port_dst']} souvent associé à des outils d'attaque ou à des portes dérobées")