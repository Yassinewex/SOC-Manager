from datetime import datetime
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from . import db

ROLES = {
    "admin": "Administrateur",
    "analyste_l1": "Analyste SOC L1",
    "analyste_l2": "Analyste SOC L2",
    "responsable_soc": "Responsable SOC",
}
GRAVITES = ["faible", "moyenne", "elevee", "critique"]
STATUTS_ALERTE = ["nouvelle", "en_analyse", "traitee", "faux_positif"]
STATUTS_INCIDENT = ["nouveau", "en_investigation", "escalade", "resolu", "cloture"]
PHASES_NIST = ["preparation", "detection_analyse", "confinement",
               "eradication_recuperation", "retour_experience"]

# Table d'association alerte <-> incident (plusieurs alertes par incident)
incident_alertes = db.Table(
    "incident_alertes",
    db.Column("incident_id", db.Integer, db.ForeignKey("incident.id"), primary_key=True),
    db.Column("alerte_id", db.Integer, db.ForeignKey("alerte.id"), primary_key=True),
)
# Table d'association IOC <-> alerte
alerte_iocs = db.Table(
    "alerte_iocs",
    db.Column("alerte_id", db.Integer, db.ForeignKey("alerte.id"), primary_key=True),
    db.Column("ioc_id", db.Integer, db.ForeignKey("ioc.id"), primary_key=True),
)


# Table d'association incident <-> IOC (un IOC peut servir plusieurs incidents)
incident_iocs = db.Table(
    "incident_iocs",
    db.Column("incident_id", db.Integer, db.ForeignKey("incident.id"), primary_key=True),
    db.Column("ioc_id", db.Integer, db.ForeignKey("ioc.id"), primary_key=True),
)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    nom_complet = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="analyste_l1")
    actif = db.Column(db.Boolean, default=True)
    cree_le = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, pwd):
        self.password_hash = generate_password_hash(pwd)

    def check_password(self, pwd):
        return check_password_hash(self.password_hash, pwd)

    @property
    def role_libelle(self):
        return ROLES.get(self.role, self.role)

    @property
    def is_active(self):
        return self.actif


class Equipement(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(120), nullable=False)
    adresse_ip = db.Column(db.String(45), nullable=False)
    systeme = db.Column(db.String(80))
    etat = db.Column(db.String(20), default="actif")  # actif / inactif / non_supervise
    agent_wazuh_id = db.Column(db.String(20))
    derniere_communication = db.Column(db.DateTime)


class Evenement(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    horodatage = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    source = db.Column(db.String(40))  # windows, auth.log, ssh, syslog, suricata, wazuh
    type_evenement = db.Column(db.String(80), index=True)
    utilisateur = db.Column(db.String(80), index=True)
    ip_source = db.Column(db.String(45), index=True)
    message = db.Column(db.Text)
    equipement_id = db.Column(db.Integer, db.ForeignKey("equipement.id"))
    equipement = db.relationship("Equipement", backref="evenements")


class Alerte(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    horodatage = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    source_detection = db.Column(db.String(40))  # wazuh / suricata
    regle_id = db.Column(db.String(40))
    description = db.Column(db.Text, nullable=False)
    ip_concernee = db.Column(db.String(45))
    utilisateur_concerne = db.Column(db.String(80))
    gravite = db.Column(db.String(20), default="moyenne")
    statut = db.Column(db.String(20), default="nouvelle")
    technique_mitre = db.Column(db.String(20))  # ex. T1110
    analyse = db.Column(db.Text)
    decision = db.Column(db.Text)
    equipement_id = db.Column(db.Integer, db.ForeignKey("equipement.id"))
    assignee_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    equipement = db.relationship("Equipement", backref="alertes")
    assignee = db.relationship("User")
    iocs = db.relationship("IOC", secondary=alerte_iocs, backref="alertes")


class Incident(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    titre = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    statut = db.Column(db.String(20), default="nouveau")
    priorite = db.Column(db.String(20), default="moyenne")
    phase_nist = db.Column(db.String(30), default="detection_analyse")
    cree_le = db.Column(db.DateTime, default=datetime.utcnow)
    cloture_le = db.Column(db.DateTime)
    createur_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    assignee_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    responsable_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    createur = db.relationship("User", foreign_keys=[createur_id])
    assignee = db.relationship("User", foreign_keys=[assignee_id])
    responsable = db.relationship("User", foreign_keys=[responsable_id])
    alertes = db.relationship("Alerte", secondary=incident_alertes, backref="incidents")
    iocs_associes = db.relationship("IOC", secondary=incident_iocs, backref="incidents_lies")


class Commentaire(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"), nullable=False)
    auteur_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    texte = db.Column(db.Text, nullable=False)
    cree_le = db.Column(db.DateTime, default=datetime.utcnow)
    incident = db.relationship("Incident", backref="commentaires")
    auteur = db.relationship("User")


class ActionNIST(db.Model):
    """Action de réponse à incident rattachée à une phase NIST."""
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"), nullable=False)
    phase = db.Column(db.String(30), nullable=False)
    description = db.Column(db.Text, nullable=False)
    responsable_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    statut = db.Column(db.String(20), default="a_faire")  # a_faire / en_cours / realisee / validee
    preuve = db.Column(db.Text)
    incident = db.relationship("Incident", backref="actions_nist")
    responsable = db.relationship("User")


class Piece(db.Model):
    """Preuve / fichier joint à un incident."""
    id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"), nullable=False)
    nom_fichier = db.Column(db.String(255), nullable=False)
    chemin = db.Column(db.String(500), nullable=False)
    ajoute_par_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    ajoute_le = db.Column(db.DateTime, default=datetime.utcnow)
    incident = db.relationship("Incident", backref="pieces")


class Capture(db.Model):
    """Capture réseau analysée (PCAP) ou fichier Suricata importé : résumé conservé en base (Module 5)."""
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(160), nullable=False)
    type = db.Column(db.String(12), default="pcap")  # pcap / suricata
    sha256 = db.Column(db.String(64), unique=True, nullable=False, index=True)
    nb_paquets = db.Column(db.Integer, default=0)
    nb_flux = db.Column(db.Integer, default=0)
    nb_suspects = db.Column(db.Integer, default=0)
    resume = db.Column(db.Text)  # JSON : protocoles, durée, sortie TShark/Suricata...
    analyse_le = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    auteur_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    auteur = db.relationship("User")
    flux = db.relationship("FluxReseau", backref="capture", cascade="all, delete-orphan")


class FluxReseau(db.Model):
    """Flux réseau issu d'une capture PCAP/PCAPNG ou d'une détection Suricata (Module 5)."""
    id = db.Column(db.Integer, primary_key=True)
    fichier_source = db.Column(db.String(160), default="capture.pcap")
    protocole = db.Column(db.String(16), default="TCP")
    ip_src = db.Column(db.String(45), nullable=False, index=True)
    ip_dst = db.Column(db.String(45), nullable=False, index=True)
    port_src = db.Column(db.Integer)
    port_dst = db.Column(db.Integer)
    service = db.Column(db.String(40))
    nb_paquets = db.Column(db.Integer, default=1)
    nb_octets = db.Column(db.Integer, default=0)
    suspect = db.Column(db.Boolean, default=False, index=True)
    motif = db.Column(db.Text)
    signature_suricata = db.Column(db.String(255))
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"), nullable=True)
    capture_id = db.Column(db.Integer, db.ForeignKey("capture.id"), nullable=True, index=True)
    analyse_le = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    incident = db.relationship("Incident", backref="flux_reseau")


class IOC(db.Model):
    """Indicateur de compromission enrichi avec score de confiance et mapping MITRE (Module 6)."""
    id = db.Column(db.Integer, primary_key=True)
    type = db.Column(db.String(20), nullable=False)  # ip / domain / hash / url
    valeur = db.Column(db.String(255), nullable=False, index=True)
    menace = db.Column(db.String(150))  # Nom de la menace / campagne
    description = db.Column(db.Text)
    source = db.Column(db.String(40), default="manuel")  # manuel / misp / otx
    confiance = db.Column(db.Integer, default=85)  # 0-100 %
    tactique_mitre = db.Column(db.String(100))
    technique_mitre = db.Column(db.String(40))
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"), nullable=True)
    cree_le = db.Column(db.DateTime, default=datetime.utcnow)
    incident = db.relationship("Incident", backref="iocs")


class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    titre = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    statut = db.Column(db.String(20), default="ouvert")
    priorite = db.Column(db.String(20), default="moyenne")
    incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"))
    assignee_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    cree_le = db.Column(db.DateTime, default=datetime.utcnow)
    assignee = db.relationship("User")


class Historique(db.Model):
    """Journal d'audit de toutes les actions des utilisateurs."""
    id = db.Column(db.Integer, primary_key=True)
    horodatage = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    utilisateur_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    action = db.Column(db.String(80), nullable=False)
    objet = db.Column(db.String(80))
    objet_id = db.Column(db.Integer)
    details = db.Column(db.Text)
    utilisateur = db.relationship("User")
