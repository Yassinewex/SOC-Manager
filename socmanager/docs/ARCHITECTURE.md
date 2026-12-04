# Architecture de SOCManager

```
Navigateur ── Interface Web (Bootstrap) ──┐
Scripts / outils ── API REST JSON (/api) ──┤
                                           ▼
                     Backend Flask (blueprints) + authentification, rôles, CSRF, audit
        ┌───────────────┬───────────────┬────────────────┬──────────────┐
   collecte.py      pcap_analyzer     misp_client     nist.py / rapports.py
   winlogs.py        ids.py (Suricata   mitre.py        pdf_report.py
   wazuh_client.py   + TShark option)
        │               │                │
   Wazuh (API 55000 +   Suricata (eve.json  MISP (API REST)
   indexeur 9200)       ou rejeu d'un PCAP) ou mode démo hors-ligne
                                           ▼
                           PostgreSQL (SQLite en développement)
```
Principe : Wazuh, Suricata et MISP restent les outils spécialisés ; SOCManager est la couche applicative qui les connecte
(aucun SIEM n'est réimplémenté). OpenSearch (optionnel) est celui de l'indexeur Wazuh, lu par `wazuh_client.py`.

## Choix à justifier à l'oral
- **Parsers purs** (`winlogs.py`, `pcap_analyzer.py`, `mitre.py`, `misp_client.py`) : sans base de données, donc testables seuls.
- **PCAP en Python standard** : fonctionne partout sans installer Wireshark ; TShark et Suricata sont utilisés en plus si présents.
- **Déduplication** par SHA-256 des captures et par clé (date, type, utilisateur, IP, message) pour les journaux : réimporter ne crée pas de doublons.
- **Réinitialisation par scénario** (`nettoyage.py`) : supprime proprement les tables liées (incidents, preuves, associations).
- **Rôles** : admin (comptes/équipements), L1 (triage), L2 (investigation), Responsable SOC (validation, clôture, rapports).
