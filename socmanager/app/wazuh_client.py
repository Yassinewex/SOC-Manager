"""Client Wazuh (bibliothèque standard uniquement).

 - Agents  : API Wazuh (port 55000), authentification JWT.
 - Alertes : indexeur Wazuh (port 9200, API OpenSearch) — l'API 55000 n'expose pas les alertes.
Les réponses sont renvoyées au format déjà géré par collecte.py (affected_items / alerts.json),
ce qui garantit les mêmes règles de déduplication que l'import par fichier.
"""
import base64
import json
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timedelta


class WazuhErreur(Exception):
    pass


def _contexte(verifier):
    ctx = ssl.create_default_context()
    if not verifier:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _requete(url, methode="GET", entetes=None, corps=None, verifier=False, timeout=20):
    data = json.dumps(corps).encode() if corps is not None else None
    req = urllib.request.Request(url, data=data, method=methode, headers=entetes or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_contexte(verifier)) as r:
            return r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        raise WazuhErreur(f"{url} : HTTP {e.code} ({'identifiants refusés' if e.code == 401 else e.reason})")
    except (urllib.error.URLError, OSError) as e:
        raise WazuhErreur(f"{url} : connexion impossible ({getattr(e, 'reason', e)})")


def _basic(user, pwd):
    return "Basic " + base64.b64encode(f"{user}:{pwd}".encode()).decode()


def configure(cfg):
    return dict(api=bool(cfg["WAZUH_API_URL"]), indexeur=bool(cfg["WAZUH_INDEXER_URL"]))


def recuperer_agents(cfg):
    """Retourne le texte JSON {data:{affected_items:[...]}} de GET /agents."""
    base = cfg["WAZUH_API_URL"].rstrip("/")
    v = cfg["WAZUH_VERIFY_TLS"]
    jeton = _requete(f"{base}/security/user/authenticate?raw=true", "POST",
                     {"Authorization": _basic(cfg["WAZUH_API_USER"], cfg["WAZUH_API_PASSWORD"])},
                     verifier=v).strip()
    return _requete(f"{base}/agents?limit=500&select=id,name,ip,os.name,os.version,status,lastKeepAlive",
                    entetes={"Authorization": f"Bearer {jeton}"}, verifier=v)


def recuperer_alertes(cfg, heures=24, taille=1000):
    """Retourne les alertes au format alerts.json (un JSON par ligne)."""
    base = cfg["WAZUH_INDEXER_URL"].rstrip("/")
    depuis = (datetime.utcnow() - timedelta(hours=heures)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    requete = {"size": taille, "sort": [{"timestamp": "asc"}],
               "query": {"bool": {"filter": [
                   {"range": {"timestamp": {"gte": depuis}}},
                   {"range": {"rule.level": {"gte": cfg["WAZUH_ALERT_MIN_LEVEL"]}}}]}}}
    rep = _requete(f"{base}/wazuh-alerts-*/_search", "POST",
                   {"Authorization": _basic(cfg["WAZUH_INDEXER_USER"], cfg["WAZUH_INDEXER_PASSWORD"]),
                    "Content-Type": "application/json"},
                   corps=requete, verifier=cfg["WAZUH_VERIFY_TLS"], timeout=60)
    try:
        hits = json.loads(rep)["hits"]["hits"]
    except (ValueError, KeyError):
        raise WazuhErreur("Réponse inattendue de l'indexeur Wazuh.")
    return "\n".join(json.dumps(h["_source"]) for h in hits)
