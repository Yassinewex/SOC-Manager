"""Page Scénarios : guide pas à pas des 4 scénarios + réinitialisation de chacun (nouvelle démonstration propre)."""
from flask import Blueprint, render_template, request, flash, redirect, url_for
from flask_login import login_required
from . import db
from .models import (Evenement, Alerte, Capture, FluxReseau, IOC, Incident, Ticket, ActionNIST, Historique)
from .utils import roles_requis, journaliser
from .nettoyage import RESETS
from .demo import charger_demo

bp = Blueprint("scenarios", __name__, url_prefix="/scenarios")
GESTION = ("admin", "responsable_soc")

SCENARIOS = [
    dict(cle="ssh", numero=1, titre="Tentatives répétées de connexion SSH", notions="Journaux Linux, SIEM, triage, escalade",
         etapes=["Journaux > importer samples/auth.log (type Linux auth.log, machine srv-linux-01), puis samples/alerts.json (Wazuh).",
                 "Journaux > filtre « Échecs d'authentification » : repérer l'IP source.",
                 "Journaux > Connexions inhabituelles : la connexion réussie après les échecs.",
                 "Triage : prendre l'alerte en charge, qualifier, la transférer à L2 ou créer un incident.",
                 "Alertes : sélectionner les alertes SSH > « Créer un incident » et l'assigner."]),
    dict(cle="reseau", numero=2, titre="Activité réseau suspecte (PCAP + Suricata)", notions="TCP/IP, PCAP, Wireshark, IDS",
         etapes=["Analyse PCAP > charger samples/lab.pcap (généré par samples/generer_labo.py) : flux, protocoles, ports.",
                 "Les flux suspects (scan, Telnet, port 4444, tunnel DNS) sont marqués ; la capture reste enregistrée.",
                 "Analyse PCAP > importer samples/eve.json (alertes Suricata) : alertes injectées dans le SIEM.",
                 "Ouvrir un incident depuis un flux suspect, ou associer les alertes réseau à un incident existant."]),
    dict(cle="ioc", numero=3, titre="Investigation d'un IOC (MISP + ATT&CK)", notions="IOC, TTP, Threat Intelligence",
         etapes=["Threat Intel > Rechercher dans MISP : 203.0.113.45 (mode démo hors-ligne, ou MISP réel si configuré).",
                 "Importer l'IOC : corrélation automatique avec les alertes qui le mentionnent.",
                 "Ouvrir l'incident concerné > section Threat Intelligence > associer l'IOC et écrire la conclusion.",
                 "Vérifier la technique MITRE ATT&CK retenue (ex. T1071 Application Layer Protocol)."]),
    dict(cle="incident", numero=4, titre="Gestion complète d'un incident", notions="SOC L1/L2, NIST, escalade, reporting",
         etapes=["Créer un incident, évaluer la priorité, l'affecter à un analyste L1.",
                 "Escalader vers un analyste L2 si nécessaire.",
                 "Plan NIST : actions de préparation, d'analyse, de confinement, d'éradication, retour d'expérience (avec preuves).",
                 "Le Responsable SOC valide les actions, passe l'incident à « Résolu » puis « Clôturé ».",
                 "Générer le rapport final NIST (PDF) et le rapport SOC (Rapports)."]),
]


def _compteurs():
    return {
        "ssh": [("événements de journaux", Evenement.query.count()),
                ("alertes Wazuh", Alerte.query.filter_by(source_detection="wazuh").count())],
        "reseau": [("captures", Capture.query.count()), ("flux", FluxReseau.query.count()),
                   ("alertes Suricata", Alerte.query.filter_by(source_detection="suricata").count())],
        "ioc": [("IOC", IOC.query.count())],
        "incident": [("incidents", Incident.query.count()), ("actions NIST", ActionNIST.query.count()),
                     ("tickets", Ticket.query.count())],
    }


@bp.route("/")
@login_required
def liste():
    return render_template("scenarios.html", scenarios=SCENARIOS, compteurs=_compteurs())


@bp.route("/<cle>/reinitialiser", methods=["POST"])
@login_required
@roles_requis(*GESTION)
def reinitialiser(cle):
    if cle not in RESETS and cle != "tout":
        flash("Scénario inconnu.", "danger")
        return redirect(url_for("scenarios.liste"))
    cles = list(RESETS) if cle == "tout" else [cle]
    # ordre : incidents d'abord (ils dépendent des alertes/flux), puis le reste
    ordre = [c for c in ("incident", "reseau", "ioc", "ssh") if c in cles]
    bilan = {}
    for c in ordre:
        bilan.update(RESETS[c]())
    db.session.commit()
    detail = ", ".join(f"{v} {k}" for k, v in bilan.items())
    journaliser("reinitialisation_scenario", "scenario", None, f"{cle} : {detail}")
    flash(f"Scénario « {cle} » réinitialisé ({detail}). Vous pouvez recommencer la démonstration.", "success")
    return redirect(url_for("scenarios.liste"))


@bp.route("/charger-demo", methods=["POST"])
@login_required
@roles_requis(*GESTION)
def charger():
    eq, al, ev = charger_demo()  # ne recharge rien si des alertes existent déjà (évite les doublons)
    if not al:
        flash("Des alertes existent déjà : faites d'abord « Tout réinitialiser » pour repartir des données de démo.", "info")
        return redirect(url_for("scenarios.liste"))
    journaliser("chargement_demo", "scenario", None, f"{al} alertes")
    flash(f"Données de démonstration chargées : {al} alertes, {ev} événements.", "success")
    return redirect(url_for("scenarios.liste"))
