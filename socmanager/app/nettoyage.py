"""Suppression propre des données (réinitialisation des scénarios) — gère les tables liées et les fichiers."""
import os
import shutil
from flask import current_app
from . import db
from .models import (Incident, Alerte, Commentaire, ActionNIST, Piece, Ticket, FluxReseau, IOC, Evenement,
                     Capture)


def supprimer_incident(inc):
    for c in list(inc.commentaires):
        db.session.delete(c)
    for a in list(inc.actions_nist):
        db.session.delete(a)
    for t in Ticket.query.filter_by(incident_id=inc.id).all():
        db.session.delete(t)
    for f in FluxReseau.query.filter_by(incident_id=inc.id).all():
        f.incident_id = None
    for i in IOC.query.filter_by(incident_id=inc.id).all():
        i.incident_id = None
    for a in inc.alertes:
        if a.statut == "en_analyse":
            a.statut = "nouvelle"
    inc.alertes = []
    inc.iocs_associes = []
    for p in list(inc.pieces):
        db.session.delete(p)
    dossier = os.path.join(current_app.instance_path, "uploads", str(inc.id))
    shutil.rmtree(dossier, ignore_errors=True)
    db.session.delete(inc)


def supprimer_alertes(alertes):
    """Supprime des alertes ; les incidents qui n'étaient composés que de ces alertes sont supprimés aussi."""
    ids = {a.id for a in alertes}
    touches = {i for a in alertes for i in a.incidents}
    for inc in touches:
        if all(a.id in ids for a in inc.alertes) and not inc.flux_reseau:
            supprimer_incident(inc)
    db.session.flush()
    for a in alertes:
        a.incidents = []
        a.iocs = []
        db.session.delete(a)


def reset_ssh():
    """Scénario 1 : événements de journaux + alertes Wazuh (et incidents qui n'en dépendaient que)."""
    al = Alerte.query.filter(Alerte.source_detection == "wazuh").all()
    ev = Evenement.query.filter(Evenement.source.in_(("ssh", "auth.log", "syslog", "windows", "wazuh"))).delete(
        synchronize_session=False)
    supprimer_alertes(al)
    return {"événements": ev, "alertes": len(al)}


def reset_reseau():
    """Scénario 2 : captures, flux, alertes Suricata (et incidents qui n'en dépendaient que)."""
    flux_inc = {f.incident for f in FluxReseau.query.filter(FluxReseau.incident_id.isnot(None)).all() if f.incident}
    al = Alerte.query.filter(Alerte.source_detection == "suricata").all()
    nb_c = Capture.query.count()
    nb_f = FluxReseau.query.count()
    for inc in flux_inc:
        if not inc.alertes or all(a in al for a in inc.alertes):
            supprimer_incident(inc)
    db.session.flush()
    FluxReseau.query.filter(FluxReseau.incident_id.isnot(None)).update({"incident_id": None})
    for c in Capture.query.all():
        db.session.delete(c)
    FluxReseau.query.delete()
    Evenement.query.filter(Evenement.source == "suricata").delete(synchronize_session=False)
    supprimer_alertes(al)
    return {"captures": nb_c, "flux": nb_f, "alertes Suricata": len(al)}


def reset_ioc():
    """Scénario 3 : IOC et leurs liens avec alertes / incidents."""
    n = IOC.query.count()
    for i in IOC.query.all():
        i.alertes = []
        i.incidents_lies = []
        db.session.delete(i)
    return {"IOC": n}


def reset_incidents():
    """Scénario 4 : tous les incidents, tickets, actions NIST, commentaires, preuves."""
    n = Incident.query.count()
    for inc in Incident.query.all():
        supprimer_incident(inc)
    for t in Ticket.query.all():
        db.session.delete(t)
    return {"incidents": n}


RESETS = {"ssh": reset_ssh, "reseau": reset_reseau, "ioc": reset_ioc, "incident": reset_incidents}
