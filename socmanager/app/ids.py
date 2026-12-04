"""Intégration Suricata / TShark (Module 5) : import d'eve.json, exécution optionnelle des outils s'ils sont installés."""
import json
import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from . import db
from .models import FluxReseau, Alerte, Evenement, Equipement, Capture

GRAVITE_SURICATA = {1: "critique", 2: "elevee", 3: "moyenne"}


def suricata_disponible():
    return shutil.which("suricata") is not None


def tshark_disponible():
    return shutil.which("tshark") is not None


def executer_suricata(data, timeout=120):
    """Rejoue un PCAP dans Suricata (mode hors-ligne) et retourne le contenu d'eve.json."""
    with tempfile.TemporaryDirectory() as d:
        chemin = os.path.join(d, "capture.pcap")
        with open(chemin, "wb") as f:
            f.write(data)
        subprocess.run([shutil.which("suricata"), "-r", chemin, "-l", d, "-k", "none"],
                       capture_output=True, timeout=timeout, check=False)
        eve = os.path.join(d, "eve.json")
        return open(eve, encoding="utf-8", errors="replace").read() if os.path.exists(eve) else ""


def hierarchie_tshark(data, timeout=60):
    """Hiérarchie des protocoles vue par TShark (texte)."""
    with tempfile.TemporaryDirectory() as d:
        chemin = os.path.join(d, "capture.pcap")
        with open(chemin, "wb") as f:
            f.write(data)
        r = subprocess.run([shutil.which("tshark"), "-r", chemin, "-q", "-z", "io,phs"],
                           capture_output=True, text=True, timeout=timeout, check=False)
        return (r.stdout or r.stderr)[:4000]


def _date(ev):
    from .collecte import parse_iso
    return parse_iso(ev.get("timestamp")) or datetime.utcnow()


def importer_eve(texte, nom, capture=None):
    """Crée flux + alertes + événements à partir d'un eve.json. Retourne le nombre d'alertes importées."""
    par_ip = {}
    for e in Equipement.query.all():
        par_ip.setdefault(e.adresse_ip, e)
    n = 0
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        if not ligne:
            continue
        try:
            ev = json.loads(ligne)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        info = ev.get("alert") or {}
        sig = info.get("signature", "Alerte Suricata")
        ip_src, ip_dst = ev.get("src_ip", "0.0.0.0"), ev.get("dest_ip", "0.0.0.0")
        proto = (ev.get("proto") or "TCP").upper()
        dt = _date(ev)
        eq = par_ip.get(ip_dst) or par_ip.get(ip_src)
        db.session.add(FluxReseau(fichier_source=nom, protocole=proto, ip_src=ip_src, ip_dst=ip_dst,
                                  port_src=ev.get("src_port"), port_dst=ev.get("dest_port"), suspect=True,
                                  motif=f"Suricata : {sig}", signature_suricata=sig, analyse_le=dt,
                                  capture_id=capture.id if capture else None))
        db.session.add(Alerte(horodatage=dt, source_detection="suricata", regle_id=str(info.get("signature_id", "")),
                              description=f"[Suricata] {sig} ({ip_src} -> {ip_dst})", ip_concernee=ip_src,
                              gravite=GRAVITE_SURICATA.get(info.get("severity", 2), "moyenne"),
                              equipement_id=eq.id if eq else None))
        db.session.add(Evenement(horodatage=dt, source="suricata", type_evenement="alerte_ids", ip_source=ip_src,
                                 message=f"{sig} {ip_src}:{ev.get('src_port')} -> {ip_dst}:{ev.get('dest_port')}",
                                 equipement_id=eq.id if eq else None))
        n += 1
    return n
