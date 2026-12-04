"""Données de démonstration (équipements, événements, alertes) — utilisées par seed_demo.py et la page Scénarios."""
from datetime import datetime, timedelta
from . import db
from .models import Equipement, Evenement, Alerte

ATTAQUANT = "192.168.56.20"
EQUIPEMENTS = [("srv-linux-01", "192.168.56.10", "Ubuntu 22.04", "actif", "001"),
               ("srv-web-02", "192.168.56.11", "Debian 12", "actif", "002"),
               ("pc-compta-03", "192.168.56.30", "Windows 10", "actif", "003"),
               ("pc-rh-04", "192.168.56.31", "Windows 11", "inactif", "004")]


def charger_demo(force=False):
    """Crée les données de démo. Retourne (nb_equipements, nb_alertes, nb_evenements) ; (0,0,0) si déjà présentes."""
    if not force and Alerte.query.first():
        return 0, 0, 0
    now = datetime.utcnow()
    eq = []
    for nom, ip, systeme, etat, agent in EQUIPEMENTS:
        e = Equipement.query.filter_by(nom=nom).first()
        if not e:
            e = Equipement(nom=nom, adresse_ip=ip, systeme=systeme, etat=etat, agent_wazuh_id=agent,
                           derniere_communication=now - timedelta(minutes=2 if etat == "actif" else 1500))
            db.session.add(e)
        eq.append(e)
    db.session.flush()
    for i in range(12):  # Scénario 1 : brute force SSH
        db.session.add(Evenement(horodatage=now - timedelta(minutes=30 - i), source="ssh",
                                 type_evenement="echec_authentification", utilisateur="root", ip_source=ATTAQUANT,
                                 equipement_id=eq[0].id,
                                 message=f"sshd: Failed password for root from {ATTAQUANT} port {40000 + i} ssh2"))
    A = lambda **k: Alerte(**k)
    alertes = [
        A(horodatage=now - timedelta(minutes=20), source_detection="wazuh", regle_id="5763",
          description="sshd: brute force — multiples échecs d'authentification SSH", ip_concernee=ATTAQUANT,
          utilisateur_concerne="root", gravite="elevee", technique_mitre="T1110", equipement_id=eq[0].id),
        A(horodatage=now - timedelta(minutes=18), source_detection="wazuh", regle_id="5710",
          description="sshd: tentative de connexion avec un utilisateur inexistant", ip_concernee=ATTAQUANT,
          utilisateur_concerne="admin", gravite="moyenne", technique_mitre="T1110", equipement_id=eq[0].id),
        A(horodatage=now - timedelta(hours=2), source_detection="suricata", regle_id="2010935",
          description="ET SCAN Nmap — balayage de ports détecté", ip_concernee=ATTAQUANT, gravite="moyenne",
          technique_mitre="T1046", equipement_id=eq[1].id),
        A(horodatage=now - timedelta(hours=3), source_detection="suricata", regle_id="2024897",
          description="ET MALWARE — communication vers un domaine suspect", ip_concernee="203.0.113.45",
          gravite="critique", technique_mitre="T1071", equipement_id=eq[2].id),
        A(horodatage=now - timedelta(hours=5), source_detection="wazuh", regle_id="18152",
          description="Windows: plusieurs échecs d'ouverture de session", ip_concernee="192.168.56.31",
          utilisateur_concerne="rh.user", gravite="moyenne", technique_mitre="T1110", equipement_id=eq[3].id),
        A(horodatage=now - timedelta(hours=8), source_detection="wazuh", regle_id="550",
          description="Modification d'un fichier sensible (/etc/passwd)", utilisateur_concerne="root",
          gravite="elevee", technique_mitre="T1098", equipement_id=eq[0].id),
        A(horodatage=now - timedelta(hours=10), source_detection="wazuh", regle_id="5501",
          description="Ouverture de session PAM réussie", utilisateur_concerne="deploy", gravite="faible",
          equipement_id=eq[1].id),
        A(horodatage=now - timedelta(days=1), source_detection="wazuh", regle_id="40101",
          description="Attaque web : injection SQL probable", ip_concernee="198.51.100.77", gravite="critique",
          technique_mitre="T1190", equipement_id=eq[1].id),
        A(horodatage=now - timedelta(days=1, hours=3), source_detection="suricata", regle_id="2100498",
          description="GPL ATTACK_RESPONSE — signature id check", ip_concernee="198.51.100.77", gravite="elevee",
          equipement_id=eq[1].id),
        A(horodatage=now - timedelta(days=2), source_detection="wazuh", regle_id="502",
          description="Redémarrage de l'agent Wazuh", gravite="faible", equipement_id=eq[2].id),
    ]
    db.session.add_all(alertes)
    db.session.commit()
    return len(eq), len(alertes), 12
