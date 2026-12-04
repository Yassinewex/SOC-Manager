# Les 4 scénarios pas à pas

Préparation : `python seed.py && python seed_demo.py && python samples/generer_labo.py && python run.py`.
Comptes (mot de passe `Soc@2026`) : `admin`, `manager`, `l1`, `l2`. Entre deux scénarios : **Scénarios > Réinitialiser** (compte `manager`).

## Scénario 1 — Brute force SSH
1. `l2` : Journaux > Importer > type « Linux auth.log / SSH », machine `srv-linux-01`, fichier `samples/auth.log`.
2. Même page : type « Wazuh alerts.json », fichier `samples/alerts.json`. (Optionnel : « Windows Security » + `samples/windows_security.json`.)
3. Journaux > filtre « Échecs d'authentification » : on voit l'IP source et les échecs répétés.
4. Journaux > « Connexions inhabituelles » : succès de `root` après des dizaines d'échecs.
5. `l1` : Triage > prendre l'alerte, ATT&CK suggéré T1110, « Transférer L2 ».
6. `l2` : Alertes > cocher les alertes SSH > « Créer un incident » > assigner.

## Scénario 2 — Activité réseau suspecte
1. Analyse PCAP > `samples/lab.pcap` : balayage de ports, Telnet en clair, port 4444, nom DNS très long.
2. La capture est enregistrée (liste « Captures enregistrées ») ; en réimportant le même fichier, aucun doublon.
3. Importer `samples/eve.json` (alertes Suricata) : elles apparaissent dans Alertes.
4. Sur un flux suspect > « Ouvrir incident » ; ou associer les alertes réseau à un incident.

## Scénario 3 — Investigation d'un IOC
1. Threat Intel > « Rechercher dans MISP » : `203.0.113.45` (IOC de test, mode démo ou MISP réel).
2. « Importer + corréler » : l'IOC est lié aux alertes qui le contiennent ; la technique T1071 est reprise.
3. Incident concerné > bloc Threat Intelligence : associer l'IOC, saisir la conclusion (enregistrée en commentaire).

## Scénario 4 — Incident complet
1. Créer l'incident (depuis des alertes), priorité, affecter à `l1`.
2. `l1` : Escalader vers `l2`.
3. Plan NIST : une ou plusieurs actions par phase (préparation → retour d'expérience), preuve obligatoire, validation par `manager`.
4. `manager` : statut « Résolu » puis « Clôturé » (exige le dossier NIST complet).
5. Rapport NIST (PDF) sur l'incident, et rapport SOC (`/rapports`).
