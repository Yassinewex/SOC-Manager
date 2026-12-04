# SOCManager — Security Operations Center Management Platform

Application Web (Flask + PostgreSQL) qui connecte Wazuh, Suricata, MISP et MITRE ATT&CK et permet à une équipe SOC
de superviser, détecter, trier, investiguer et répondre aux incidents. Les 10 modules du sujet sont couverts.

## Lancement rapide
    pip install -r requirements.txt
    python seed.py                       # comptes (mot de passe : Soc@2026) : admin, manager, l1, l2
    python seed_demo.py                  # équipements, événements et alertes de démonstration
    python samples/generer_labo.py       # lab.pcap, eve.json, windows_security.json (datés d'aujourd'hui)
    python run.py                        # http://localhost:5000

Docker : `docker compose up --build` (PostgreSQL + SOCManager). Définir `SECRET_KEY` dans `.env` (voir `.env.example`).
Tests : `pip install -r requirements-dev.txt && python -m pytest`.

## Modules
| # | Module | Où |
|---|--------|----|
| 1 | Tableau de bord | `/` |
| 2 | Équipements / agents Wazuh | `/equipements` |
| 3 | Journaux : auth.log, SSH, **Windows Security (4624/4625/4672/4720/4740/1102)**, Wazuh, Suricata | `/logs` |
| 4 | Alertes (SIEM) | `/alertes` |
| 5 | PCAP + Suricata (captures **conservées**, sans doublon ; TShark/Suricata utilisés s'ils sont installés) | `/pcap` |
| 6 | Threat Intelligence : IOC, **recherche MISP**, **référentiel MITRE ATT&CK** | `/iocs` |
| 7 | **Triage L1** (file d'attente, faux positif, transfert L2) | `/triage` |
| 8 | Incidents, commentaires, preuves, **IOC / ATT&CK / flux liés à l'incident** | `/incidents` |
| 9 | Réponse NIST + rapport final PDF | `/incidents/<id>` |
| 10 | Rôles, statistiques, rapports PDF | `/rapports`, `/utilisateurs` |
| — | **Scénarios guidés + bouton de réinitialisation** | `/scenarios` |
| — | **API REST JSON** | `/api/stats`, `/api/alertes`, `/api/incidents`, `/api/iocs`, `/api/equipements`, `/api/evenements` |

## Rejouer un scénario proprement
Page **Scénarios** (Responsable SOC ou Administrateur) : chaque scénario a un bouton **Réinitialiser** qui supprime
seulement ses données (S1 journaux+alertes Wazuh, S2 captures/flux/alertes Suricata, S3 IOC, S4 incidents/NIST/tickets).
« Tout réinitialiser » conserve les comptes et les équipements. Les captures PCAP ne disparaissent jamais d'elles-mêmes :
elles restent consultables (`/pcap`) jusqu'à suppression manuelle ou réinitialisation.

## Connexions réelles
- **Wazuh** : `WAZUH_API_URL`, `WAZUH_API_USER/PASSWORD` (agents, port 55000) et `WAZUH_INDEXER_URL/USER/PASSWORD` (alertes, port 9200).
  Journaux > « Synchroniser maintenant » ou cron `*/5 * * * * python sync_wazuh.py 1`.
- **MISP** : `MISP_URL` et `MISP_KEY`. Sans ces variables, la recherche fonctionne en mode démonstration
  (`samples/misp_events.json`, IOC de test documentés : 203.0.113.45, malicious.example.test, hash EICAR…).
- **Suricata / TShark** : si les binaires sont installés sur la machine, des cases à cocher apparaissent dans `/pcap`.
  Voir `docs/LABO.md`.

## Sécurité
Jeton CSRF sur tous les formulaires, limitation des tentatives de connexion (5 / 10 min), politique de mot de passe
(10 caractères, lettres + chiffres), changement de mot de passe, redirection post-login contrôlée, en-têtes HTTP de
sécurité, cookies HttpOnly/SameSite, extensions de fichiers filtrées, audit complet (Historique).
En production : `SECRET_KEY` aléatoire, `SESSION_COOKIE_SECURE=1` derrière HTTPS, changer les mots de passe de démo.

## Documentation
- `docs/ARCHITECTURE.md` — architecture et choix techniques
- `docs/SCENARIOS.md` — les 4 scénarios pas à pas, avec fichiers d'exemple
- `docs/LABO.md` — brancher un vrai Wazuh / Suricata / MISP
