"""Client MISP (Module 6) : recherche d'un IOC via l'API REST de MISP, ou mode démonstration hors-ligne.

Mode réel  : variables MISP_URL et MISP_KEY renseignées -> POST {MISP_URL}/attributes/restSearch.
Mode démo  : sinon, lecture de samples/misp_events.json (même format de réponse que MISP).
"""
import json
import os
import re
import ssl
import urllib.error
import urllib.request

ECHANTILLON = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "samples", "misp_events.json")
RE_TECH = re.compile(r"T\d{4}(?:\.\d{3})?")
TYPES = {"ip-src": "ip", "ip-dst": "ip", "ip-src|port": "ip", "ip-dst|port": "ip", "domain": "domain",
         "hostname": "domain", "url": "url", "md5": "hash", "sha1": "hash", "sha256": "hash",
         "filename|sha256": "hash", "filename|md5": "hash"}


class MispErreur(Exception):
    pass


def mode(cfg):
    return "reel" if cfg.get("MISP_URL") and cfg.get("MISP_KEY") else "demo"


def _normaliser(attr):
    ev = attr.get("Event") or {}
    tags = [t.get("name", "") for t in (attr.get("Tag") or []) + (ev.get("Tag") or [])]
    techniques = sorted({m for t in tags for m in RE_TECH.findall(t)})
    typ_misp = attr.get("type", "")
    valeur = str(attr.get("value", ""))
    if "|" in valeur and typ_misp.startswith("filename|"):
        valeur = valeur.split("|", 1)[1]
    return dict(type=TYPES.get(typ_misp, typ_misp or "autre"), valeur=valeur,
                evenement_id=str(attr.get("event_id") or ev.get("id") or ""),
                evenement_info=ev.get("info") or "", commentaire=attr.get("comment") or "",
                tags=[t for t in tags if t], techniques=techniques,
                confiance=90 if attr.get("to_ids") else 60)


def _extraire(reponse):
    return [_normaliser(a) for a in ((reponse or {}).get("response") or {}).get("Attribute", [])]


def rechercher(valeur, cfg):
    valeur = (valeur or "").strip()
    if not valeur:
        raise MispErreur("Saisissez une valeur à rechercher (IP, domaine, hash ou URL).")
    if mode(cfg) == "demo":
        try:
            with open(ECHANTILLON, encoding="utf-8") as f:
                tout = _extraire(json.load(f))
        except (OSError, ValueError) as e:
            raise MispErreur(f"Fichier de démonstration MISP illisible : {e}")
        return [r for r in tout if valeur.lower() in r["valeur"].lower()]
    corps = json.dumps({"returnFormat": "json", "value": valeur, "limit": 50, "includeEventTags": True}).encode()
    req = urllib.request.Request(cfg["MISP_URL"].rstrip("/") + "/attributes/restSearch", data=corps, method="POST",
                                 headers={"Authorization": cfg["MISP_KEY"], "Accept": "application/json",
                                          "Content-Type": "application/json"})
    ctx = None
    if not cfg.get("MISP_VERIFY_TLS"):
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            return _extraire(json.loads(r.read().decode("utf-8")))
    except urllib.error.HTTPError as e:
        raise MispErreur(f"MISP a répondu HTTP {e.code} (clé API invalide ?).")
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise MispErreur(f"MISP injoignable : {e}")
