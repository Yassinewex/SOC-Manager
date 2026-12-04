"""Analyse des journaux Windows Security (Module 3) — module pur, sans base de données.

Formats acceptés : JSON (liste ou une ligne par événement : Get-WinEvent | ConvertTo-Json, Winlogbeat,
alertes Wazuh `data.win.*`) et CSV (Export-Csv) avec colonnes EventID, TimeCreated, Computer,
TargetUserName, IpAddress, LogonType.
"""
import csv
import io
import json
import re
from datetime import datetime, timezone

EVENEMENTS = {
    4625: "echec_authentification",
    4624: "connexion_reussie",
    4634: "deconnexion",
    4647: "deconnexion",
    4672: "elevation_privileges",
    4720: "compte_cree",
    4728: "ajout_groupe_privilegie",
    4732: "ajout_groupe_privilegie",
    4740: "compte_verrouille",
    4688: "processus_cree",
    1102: "journal_efface",
}
LIBELLES = {4625: "Échec d'ouverture de session", 4624: "Ouverture de session réussie",
            4634: "Fermeture de session", 4647: "Déconnexion initiée par l'utilisateur",
            4672: "Privilèges spéciaux attribués", 4720: "Compte utilisateur créé",
            4728: "Ajout à un groupe global privilégié", 4732: "Ajout à un groupe local privilégié",
            4740: "Compte verrouillé", 4688: "Nouveau processus créé", 1102: "Journal d'audit effacé"}

ALIAS = {
    "eid": ("eventid", "event_id", "id"),
    "date": ("timecreated", "systemtime", "timestamp", "@timestamp", "time", "date"),
    "hote": ("computer", "computername", "computer_name", "hostname", "host", "name"),
    "user": ("targetusername", "username", "user", "accountname", "subjectusername"),
    "ip": ("ipaddress", "sourcenetworkaddress", "sourceaddress", "srcip", "ip"),
    "logon": ("logontype", "logon_type"),
}
FORMATS_DATE = ("%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M")


def _aplatir(obj, sortie=None, prefixe=""):
    """Dictionnaire imbriqué -> clés en minuscules (chemin complet et dernier segment)."""
    sortie = {} if sortie is None else sortie
    if isinstance(obj, dict):
        for k, v in obj.items():
            _aplatir(v, sortie, f"{prefixe}{k}.".lower())
    elif obj is not None:
        cle = prefixe[:-1]
        sortie.setdefault(cle, obj)
        sortie.setdefault(cle.rsplit(".", 1)[-1], obj)
    return sortie


def _date(valeur):
    if valeur in (None, ""):
        return None
    s = str(valeur).strip()
    m = re.match(r"^/Date\((\d+)\)/$", s)  # format ConvertTo-Json de PowerShell 5
    if m:
        return datetime.fromtimestamp(int(m.group(1)) / 1000, timezone.utc).replace(tzinfo=None)
    iso = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s).replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(iso)
        return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d
    except ValueError:
        pass
    for f in FORMATS_DATE:
        try:
            return datetime.strptime(s, f)
        except ValueError:
            continue
    return None


def _champ(plat, nom):
    for a in ALIAS[nom]:
        v = plat.get(a)
        if v not in (None, "", "-"):
            return v
    return None


def analyser_evenement(brut):
    """dict brut -> dict normalisé, ou None si l'événement n'est pas pertinent."""
    plat = _aplatir(brut)
    try:
        eid = int(str(_champ(plat, "eid")).strip())
    except (TypeError, ValueError):
        return None
    if eid not in EVENEMENTS:
        return None
    dt = _date(_champ(plat, "date"))
    if not dt:
        return None
    user = _champ(plat, "user")
    if user and str(user).endswith("$"):  # comptes machine : bruit
        return None
    ip = _champ(plat, "ip")
    if ip in ("::1", "127.0.0.1", "0.0.0.0"):
        ip = None
    logon = _champ(plat, "logon")
    hote = _champ(plat, "hote")
    msg = f"Windows Security {eid} : {LIBELLES[eid]}"
    if user:
        msg += f" — compte {user}"
    if ip:
        msg += f" depuis {ip}"
    if logon:
        msg += f" (type de session {logon})"
    return dict(horodatage=dt, host=str(hote) if hote else "", source="windows",
                type_evenement=EVENEMENTS[eid], utilisateur=str(user)[:80] if user else None,
                ip_source=str(ip)[:45] if ip else None, message=msg[:2000], event_id=eid)


def lire_texte(texte):
    """Retourne (liste d'événements bruts, nombre de lignes invalides)."""
    t = (texte or "").strip().lstrip("\ufeff")
    if not t:
        return [], 0
    if t[0] == "[":
        try:
            return [x for x in json.loads(t) if isinstance(x, dict)], 0
        except ValueError:
            return [], 1
    if t[0] == "{":
        bruts, invalides = [], 0
        for ligne in t.splitlines():
            if not ligne.strip():
                continue
            try:
                j = json.loads(ligne)
                bruts.append(j) if isinstance(j, dict) else None
            except ValueError:
                invalides += 1
        return bruts, invalides
    return list(csv.DictReader(io.StringIO(t))), 0


def analyser_texte(texte):
    """Retourne (événements normalisés, stats dict(lues, ignorees, invalides))."""
    bruts, invalides = lire_texte(texte)
    ok = [e for e in (analyser_evenement(b) for b in bruts) if e]
    return ok, dict(lues=len(bruts) + invalides, ignorees=len(bruts) - len(ok), invalides=invalides)
