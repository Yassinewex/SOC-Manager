"""Indicateurs du tableau de bord (Module 1). Regroupements faits en Python pour rester
compatibles SQLite / PostgreSQL."""
from collections import Counter
from datetime import datetime, timedelta
from sqlalchemy import func
from . import db
from .models import Evenement, Alerte, Incident, Equipement, Ticket, GRAVITES

OUVERTS = ("nouveau", "en_investigation", "escalade")
A_TRAITER = ("nouvelle", "en_analyse")
ORDRE = {g: i for i, g in enumerate(GRAVITES)}


def _compte(modele, colonne):
    return dict(db.session.query(colonne, func.count(modele.id)).group_by(colonne).all())


def indicateurs(user=None, jours=14, semaines=8):
    now = datetime.utcnow()
    aujourdhui = now.replace(hour=0, minute=0, second=0, microsecond=0)
    par_gravite = _compte(Alerte, Alerte.gravite)
    inc = _compte(Incident, Incident.statut)
    etats = _compte(Equipement, Equipement.etat)

    # --- évolution par jour
    debut_j = aujourdhui - timedelta(days=jours - 1)
    jour_tot, jour_grave = Counter(), Counter()
    for a in Alerte.query.filter(Alerte.horodatage >= debut_j):
        jour_tot[a.horodatage.date()] += 1
        if a.gravite in ("critique", "elevee"):
            jour_grave[a.horodatage.date()] += 1
    jours_liste = [(debut_j + timedelta(days=i)).date() for i in range(jours)]

    # --- évolution par semaine (semaines commençant le lundi)
    lundi = aujourdhui - timedelta(days=aujourdhui.weekday())
    debut_s = lundi - timedelta(weeks=semaines - 1)
    sem = Counter()
    for (h,) in db.session.query(Alerte.horodatage).filter(Alerte.horodatage >= debut_s):
        sem[(h - debut_s).days // 7] += 1

    # --- machines présentant des activités suspectes (alertes non traitées, 7 derniers jours)
    suspectes = {}
    for a in Alerte.query.filter(Alerte.horodatage >= now - timedelta(days=7),
                                 Alerte.statut.in_(A_TRAITER), Alerte.equipement_id.isnot(None)):
        s = suspectes.setdefault(a.equipement_id, dict(equipement=a.equipement, nb=0,
                                                       gravite="faible", derniere=a.horodatage))
        s["nb"] += 1
        s["derniere"] = max(s["derniere"], a.horodatage)
        if ORDRE[a.gravite] > ORDRE[s["gravite"]]:
            s["gravite"] = a.gravite
    suspectes = sorted(suspectes.values(), key=lambda s: (ORDRE[s["gravite"]], s["nb"]), reverse=True)[:6]

    res = dict(
        nb_evenements=db.session.query(func.count(Evenement.id)).scalar(),
        nb_alertes=sum(par_gravite.values()),
        nb_critiques=par_gravite.get("critique", 0),
        critiques_a_traiter=Alerte.query.filter(Alerte.gravite == "critique",
                                                Alerte.statut.in_(A_TRAITER)).count(),
        nb_nouvelles=Alerte.query.filter_by(statut="nouvelle").count(),
        incidents_ouverts=sum(inc.get(s, 0) for s in OUVERTS),
        incidents_resolus=inc.get("resolu", 0) + inc.get("cloture", 0),
        incidents_clotures=inc.get("cloture", 0),
        nb_supervisees=sum(n for e, n in etats.items() if e != "non_supervise"),
        gravites=[par_gravite.get(g, 0) for g in GRAVITES],
        jours=dict(labels=[d.strftime("%d/%m") for d in jours_liste],
                   total=[jour_tot[d] for d in jours_liste],
                   graves=[jour_grave[d] for d in jours_liste]),
        semaines=dict(labels=[(debut_s + timedelta(weeks=i)).strftime("sem. %d/%m") for i in range(semaines)],
                      total=[sem[i] for i in range(semaines)]),
        suspectes=suspectes,
        dernieres=Alerte.query.order_by(Alerte.horodatage.desc()).limit(8).all(),
        equipements=Equipement.query.order_by(Equipement.nom).all(),
        etats={k: etats.get(k, 0) for k in ("actif", "inactif", "non_supervise")},
    )
    if user is not None and user.role != "admin":
        res["mes"] = dict(
            alertes=Alerte.query.filter(Alerte.assignee_id == user.id, Alerte.statut.in_(A_TRAITER)).count(),
            incidents=Incident.query.filter(Incident.assignee_id == user.id,
                                            Incident.statut.in_(OUVERTS)).count(),
            tickets=Ticket.query.filter(Ticket.assignee_id == user.id, Ticket.statut != "termine").count())
    return res
