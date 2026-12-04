"""Synchronisation Wazuh -> SOCManager (utilisée par le bouton web et par sync_wazuh.py)."""
from . import wazuh_client as wc
from .collecte import importer_agents_wazuh, importer_alertes_wazuh


def synchroniser(cfg, heures=24):
    """Retourne (résultats, erreurs). Les agents d'abord, pour que les alertes retrouvent leurs machines."""
    etat, res, err = wc.configure(cfg), {}, []
    if not (etat["api"] or etat["indexeur"]):
        return res, ["Wazuh n'est pas configuré (variables WAZUH_API_URL / WAZUH_INDEXER_URL)."]
    if etat["api"]:
        try:
            res["agents"] = importer_agents_wazuh(wc.recuperer_agents(cfg))
        except (wc.WazuhErreur, ValueError) as e:
            err.append(f"Agents : {e}")
    if etat["indexeur"]:
        try:
            res["alertes"] = importer_alertes_wazuh(wc.recuperer_alertes(cfg, heures))
        except wc.WazuhErreur as e:
            err.append(f"Alertes : {e}")
    return res, err
