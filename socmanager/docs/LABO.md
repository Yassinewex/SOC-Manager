# Brancher les vrais outils (laboratoire)

Ces étapes dépendent de votre machine ; SOCManager fonctionne sans elles (imports de fichiers + mode démo MISP).

## Wazuh
1. Serveur Wazuh (all-in-one) + agent sur une VM Linux (`srv-linux-01`).
2. Variables : `WAZUH_API_URL=https://IP:55000`, `WAZUH_INDEXER_URL=https://IP:9200` + identifiants.
3. Depuis une autre VM : `for i in $(seq 1 8); do ssh faux@IP_VM; done` (mauvais mot de passe) -> alertes Wazuh (règles 5710/5763).
4. SOCManager > Journaux > « Synchroniser maintenant ».

## Suricata
- Sur la machine qui exécute SOCManager : `sudo apt install suricata` ; la case « Rejouer dans Suricata » apparaît dans `/pcap`.
- Ou en ligne de commande : `suricata -r samples/lab.pcap -l /tmp/sur` puis importer `/tmp/sur/eve.json`.

## TShark / Wireshark
`sudo apt install tshark` : case « Vue TShark » (hiérarchie des protocoles). Ouvrir `samples/lab.pcap` dans Wireshark pour la démonstration.

## MISP
Instance MISP (docker officiel ou VM). Créer une clé API, puis `MISP_URL=https://IP_MISP` et `MISP_KEY=...`.
Ajouter un événement de test avec l'attribut `203.0.113.45` (plage de documentation) et le tag
`misp-galaxy:mitre-attack-pattern="Application Layer Protocol - T1071"`.
