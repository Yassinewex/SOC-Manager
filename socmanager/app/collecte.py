"""Collecte et centralisation des journaux (Module 3) + agents Wazuh (Module 2).

Trois sources d'import, toutes utilisables hors-ligne en laboratoire :
  - /var/log/auth.log (format syslog classique ou ISO 8601 de rsyslog)
  - alerts.json de Wazuh (/var/ossec/logs/alerts/alerts.json, un JSON par ligne)
  - export JSON de la liste des agents (réponse de GET /agents de l'API Wazuh)
Les horodatages sont stockés en UTC naïf, comme le reste de l'application.
"""
import json
import re
from datetime import datetime, timedelta, timezone
from . import db
from .models import Evenement, Alerte, Equipement

MOIS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
TYPES_ECHEC = ("echec_authentification", "utilisateur_inexistant")


def parse_iso(s):
    """ISO 8601 (y compris le '+0000' de Wazuh) -> datetime UTC naïf, ou None."""
    if not s:
        return None
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", str(s).strip()).replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return d if d.year < 2100 else None


# ---------------------------------------------------------------- auth.log
RE_SYSLOG = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T\S+)|(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
RE_ECHEC = re.compile(r"Failed \S+ for (?:invalid user )?(?P<u>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
RE_INVALIDE = re.compile(r"Invalid user (?P<u>\S*) from (?P<ip>[0-9a-fA-F:.]+)")
RE_SUCCES = re.compile(r"Accepted \S+ for (?P<u>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
RE_SESSION = re.compile(r"session opened for user (?P<u>[^\s(]+)")
RE_SUDO = re.compile(r"^\s*(?P<u>\S+)\s*:.*COMMAND=")


def _date_syslog(m, now):
    if m.group("iso"):
        return parse_iso(m.group("iso"))
    h, mi, s = map(int, m.group("time").split(":"))
    try:
        d = datetime(now.year, MOIS[m.group("mon")], int(m.group("day")), h, mi, s)
    except (KeyError, ValueError):
        return None
    return d if d <= now + timedelta(days=1) else d.replace(year=now.year - 1)


def analyser_ligne_auth(ligne, now=None):
    """Retourne un dict (horodatage, host, source, type, utilisateur, ip, message) ou None."""
    now = now or datetime.utcnow()
    m = RE_SYSLOG.match(ligne.strip())
    if not m:
        return None
    dt = _date_syslog(m, now)
    if not dt:
        return None
    proc, msg = m.group("proc"), m.group("msg")
    res = None
    if proc == "sshd":
        for rx, typ in ((RE_ECHEC, "echec_authentification"),
                        (RE_INVALIDE, "utilisateur_inexistant"),
                        (RE_SUCCES, "connexion_reussie")):
            x = rx.search(msg)
            if x:
                res = (typ, x.group("u"), x.group("ip"))
                break
    if res is None:
        x = RE_SESSION.search(msg)
        if x:
            res = ("ouverture_session", x.group("u"), None)
    if res is None and proc == "sudo":
        x = RE_SUDO.match(msg)
        if x:
            res = ("elevation_privileges", x.group("u"), None)
    if res is None:
        return None
    return dict(horodatage=dt, host=m.group("host"), source="ssh" if proc == "sshd" else "auth.log",
                type_evenement=res[0], utilisateur=res[1] or None, ip_source=res[2],
                message=f"{proc}: {msg}"[:2000])


def importer_auth_log(texte, equipement_defaut_id=None):
    now = datetime.utcnow()
    lignes = [l for l in texte.splitlines() if l.strip()]
    analyses = [a for a in (analyser_ligne_auth(l, now) for l in lignes) if a]
    stats = dict(lues=len(lignes), importees=0, doublons=0, ignorees=len(lignes) - len(analyses))
    if not analyses:
        return stats
    hotes = {e.nom.lower(): e for e in Equipement.query.all()}
    mini = min(a["horodatage"] for a in analyses)
    maxi = max(a["horodatage"] for a in analyses)
    existants = {(e.horodatage, e.type_evenement, e.utilisateur, e.ip_source, e.message)
                 for e in Evenement.query.filter(Evenement.horodatage.between(mini, maxi),
                                                 Evenement.source.in_(("ssh", "auth.log")))}
    dernieres = {}
    for a in analyses:
        cle = (a["horodatage"], a["type_evenement"], a["utilisateur"], a["ip_source"], a["message"])
        if cle in existants:
            stats["doublons"] += 1
            continue
        existants.add(cle)
        eq = hotes.get(a["host"].lower())
        eq_id = eq.id if eq else equipement_defaut_id
        db.session.add(Evenement(horodatage=a["horodatage"], source=a["source"],
                                 type_evenement=a["type_evenement"], utilisateur=a["utilisateur"],
                                 ip_source=a["ip_source"], message=a["message"], equipement_id=eq_id))
        if eq_id:
            dernieres[eq_id] = max(dernieres.get(eq_id, a["horodatage"]), a["horodatage"])
        stats["importees"] += 1
    _maj_communications(dernieres)
    db.session.commit()
    return stats


def importer_windows(texte, equipement_defaut_id=None):
    """Journaux Windows Security (événements 4624, 4625, 4672, 4720, 4740, 1102...) — voir winlogs.py."""
    from .winlogs import analyser_texte
    analyses, st = analyser_texte(texte)
    stats = dict(lues=st["lues"], importees=0, doublons=0, ignorees=st["ignorees"] + st["invalides"])
    if not analyses:
        return stats
    hotes = {e.nom.lower(): e for e in Equipement.query.all()}
    mini, maxi = min(a["horodatage"] for a in analyses), max(a["horodatage"] for a in analyses)
    existants = {(e.horodatage, e.type_evenement, e.utilisateur, e.ip_source, e.message)
                 for e in Evenement.query.filter(Evenement.horodatage.between(mini, maxi),
                                                 Evenement.source == "windows")}
    dernieres = {}
    for a in analyses:
        cle = (a["horodatage"], a["type_evenement"], a["utilisateur"], a["ip_source"], a["message"])
        if cle in existants:
            stats["doublons"] += 1
            continue
        existants.add(cle)
        eq = hotes.get(a["host"].lower()) if a["host"] else None
        eq_id = eq.id if eq else equipement_defaut_id
        db.session.add(Evenement(horodatage=a["horodatage"], source="windows", type_evenement=a["type_evenement"],
                                 utilisateur=a["utilisateur"], ip_source=a["ip_source"], message=a["message"],
                                 equipement_id=eq_id))
        if eq_id:
            dernieres[eq_id] = max(dernieres.get(eq_id, a["horodatage"]), a["horodatage"])
        stats["importees"] += 1
    _maj_communications(dernieres)
    db.session.commit()
    return stats


def _maj_communications(dernieres):
    for eq_id, dt in dernieres.items():
        eq = db.session.get(Equipement, eq_id)
        if eq and (not eq.derniere_communication or eq.derniere_communication < dt):
            eq.derniere_communication = dt


# ----------------------------------------------------------- alertes Wazuh
def gravite_wazuh(niveau):
    """Niveaux Wazuh 0-15 -> gravités SOCManager."""
    niveau = int(niveau or 0)
    if niveau >= 12:
        return "critique"
    if niveau >= 8:
        return "elevee"
    if niveau >= 4:
        return "moyenne"
    return "faible"


def importer_alertes_wazuh(texte):
    stats = dict(lues=0, alertes=0, doublons=0, invalides=0, equipements_crees=0)
    entrees = []
    for ligne in texte.splitlines():
        if not ligne.strip():
            continue
        stats["lues"] += 1
        try:
            j = json.loads(ligne)
            dt = parse_iso(j["timestamp"])
            if not dt or "rule" not in j:
                raise ValueError
            entrees.append((dt, j))
        except (ValueError, KeyError, TypeError):
            stats["invalides"] += 1
    if not entrees:
        return stats
    par_agent = {e.agent_wazuh_id: e for e in Equipement.query.all() if e.agent_wazuh_id}
    par_nom = {e.nom.lower(): e for e in Equipement.query.all()}
    mini, maxi = min(d for d, _ in entrees), max(d for d, _ in entrees)
    existantes = {(a.regle_id, a.horodatage, a.equipement_id, a.ip_concernee)
                  for a in Alerte.query.filter(Alerte.horodatage.between(mini, maxi),
                                               Alerte.source_detection == "wazuh")}
    dernieres = {}
    for dt, j in entrees:
        ag, rule, data = j.get("agent") or {}, j["rule"], j.get("data") or {}
        eq = par_agent.get(str(ag.get("id"))) or par_nom.get(str(ag.get("name", "")).lower())
        if not eq and ag.get("name"):
            eq = Equipement(nom=ag["name"], adresse_ip=ag.get("ip") or "0.0.0.0", etat="actif",
                            agent_wazuh_id=str(ag.get("id") or "") or None)
            db.session.add(eq)
            db.session.flush()
            par_agent[eq.agent_wazuh_id] = par_nom[eq.nom.lower()] = eq
            stats["equipements_crees"] += 1
        ip = data.get("srcip") or None
        user = data.get("dstuser") or data.get("srcuser") or None
        cle = (str(rule.get("id")), dt, eq.id if eq else None, ip)
        if cle in existantes:
            stats["doublons"] += 1
            continue
        existantes.add(cle)
        mitre = ((rule.get("mitre") or {}).get("id") or [None])[0]
        description = rule.get("description") or "Alerte Wazuh"
        db.session.add(Alerte(horodatage=dt, source_detection="wazuh", regle_id=str(rule.get("id")),
                              description=description, ip_concernee=ip, utilisateur_concerne=user,
                              gravite=gravite_wazuh(rule.get("level")), technique_mitre=mitre,
                              equipement_id=eq.id if eq else None))
        db.session.add(Evenement(horodatage=dt, source="wazuh", type_evenement="alerte_wazuh",
                                 utilisateur=user, ip_source=ip,
                                 message=(j.get("full_log") or description)[:2000],
                                 equipement_id=eq.id if eq else None))
        if eq:
            dernieres[eq.id] = max(dernieres.get(eq.id, dt), dt)
        stats["alertes"] += 1
    _maj_communications(dernieres)
    db.session.commit()
    return stats


# ------------------------------------------------------------ agents Wazuh
ETAT_AGENT = {"active": "actif", "disconnected": "inactif",
              "never_connected": "non_supervise", "pending": "non_supervise"}


def importer_agents_wazuh(texte):
    """Accepte la réponse de l'API Wazuh (data.affected_items) ou une simple liste JSON."""
    donnees = json.loads(texte)
    agents = donnees if isinstance(donnees, list) else (donnees.get("data") or {}).get("affected_items", [])
    stats = dict(crees=0, mis_a_jour=0)
    existants = Equipement.query.all()
    par_id = {e.agent_wazuh_id: e for e in existants if e.agent_wazuh_id}
    par_nom = {e.nom.lower(): e for e in existants}
    for a in agents:
        nom, aid = a.get("name"), str(a.get("id", "")).strip() or None
        if not nom:
            continue
        os_ = a.get("os") or {}
        systeme = " ".join(x for x in (os_.get("name"), os_.get("version")) if x) or None
        eq = par_id.get(aid) or par_nom.get(nom.lower())
        if eq is None:
            eq = Equipement(nom=nom, adresse_ip=a.get("ip") or "0.0.0.0")
            db.session.add(eq)
            stats["crees"] += 1
        else:
            stats["mis_a_jour"] += 1
        eq.agent_wazuh_id = aid
        if a.get("ip"):
            eq.adresse_ip = a["ip"]
        if systeme:
            eq.systeme = systeme
        eq.etat = ETAT_AGENT.get(a.get("status"), "non_supervise")
        eq.derniere_communication = parse_iso(a.get("lastKeepAlive")) or eq.derniere_communication
    db.session.commit()
    return stats
