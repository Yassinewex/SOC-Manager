"""API REST JSON (lecture + qualification) — authentification par session (POST /login), jeton CSRF via GET /api/csrf."""
from functools import wraps
from flask import Blueprint, jsonify, request
from flask_login import current_user
from sqlalchemy import func
from . import db, mitre
from .models import (Alerte, Incident, IOC, Equipement, Evenement, FluxReseau, Capture, STATUTS_ALERTE, GRAVITES)
from .security import csrf_token
from .utils import journaliser

bp = Blueprint("api", __name__, url_prefix="/api")
EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")


def api_login(f):
    @wraps(f)
    def w(*a, **k):
        if not current_user.is_authenticated:
            return jsonify(erreur="authentification requise"), 401
        return f(*a, **k)
    return w


def _d(dt):
    return dt.isoformat() if dt else None


def s_alerte(a):
    return dict(id=a.id, horodatage=_d(a.horodatage), source=a.source_detection, regle=a.regle_id,
                description=a.description, ip=a.ip_concernee, utilisateur=a.utilisateur_concerne, gravite=a.gravite,
                statut=a.statut, mitre=a.technique_mitre, mitre_nom=mitre.nom(a.technique_mitre),
                equipement=a.equipement.nom if a.equipement else None,
                assignee=a.assignee.username if a.assignee else None, incidents=[i.id for i in a.incidents],
                iocs=[i.valeur for i in a.iocs])


def s_incident(i):
    return dict(id=i.id, titre=i.titre, statut=i.statut, priorite=i.priorite, phase_nist=i.phase_nist,
                cree_le=_d(i.cree_le), cloture_le=_d(i.cloture_le),
                assignee=i.assignee.username if i.assignee else None,
                responsable=i.responsable.username if i.responsable else None,
                alertes=[a.id for a in i.alertes], iocs=[x.valeur for x in i.iocs_associes],
                actions_nist=len(i.actions_nist))


def _pagination():
    limite = max(1, min(request.args.get("limit", 50, type=int), 500))
    return limite, max(0, request.args.get("offset", 0, type=int))


@bp.route("/csrf")
@api_login
def jeton():
    return jsonify(csrf_token=csrf_token())


@bp.route("/me")
@api_login
def moi():
    return jsonify(id=current_user.id, username=current_user.username, role=current_user.role)


@bp.route("/stats")
@api_login
def stats():
    par_gravite = dict(db.session.query(Alerte.gravite, func.count()).group_by(Alerte.gravite).all())
    return jsonify(evenements=Evenement.query.count(), alertes=Alerte.query.count(),
                   alertes_par_gravite={g: par_gravite.get(g, 0) for g in GRAVITES},
                   alertes_nouvelles=Alerte.query.filter_by(statut="nouvelle").count(),
                   incidents_ouverts=Incident.query.filter(Incident.statut != "cloture").count(),
                   incidents_clotures=Incident.query.filter_by(statut="cloture").count(),
                   equipements=Equipement.query.count(), iocs=IOC.query.count(),
                   captures=Capture.query.count(), flux_suspects=FluxReseau.query.filter_by(suspect=True).count())


@bp.route("/alertes")
@api_login
def alertes():
    q = Alerte.query
    for champ in ("gravite", "statut"):
        if request.args.get(champ):
            q = q.filter(getattr(Alerte, champ) == request.args[champ])
    if request.args.get("ip"):
        q = q.filter(Alerte.ip_concernee == request.args["ip"])
    limite, decalage = _pagination()
    total = q.count()
    lignes = q.order_by(Alerte.horodatage.desc()).offset(decalage).limit(limite).all()
    return jsonify(total=total, resultats=[s_alerte(a) for a in lignes])


@bp.route("/alertes/<int:aid>")
@api_login
def alerte(aid):
    return jsonify(s_alerte(db.get_or_404(Alerte, aid)))


@bp.route("/alertes/<int:aid>/statut", methods=["POST"])
@api_login
def alerte_statut(aid):
    if current_user.role not in EDITEURS:
        return jsonify(erreur="rôle insuffisant"), 403
    a = db.get_or_404(Alerte, aid)
    statut = (request.get_json(silent=True) or {}).get("statut")
    if statut not in STATUTS_ALERTE:
        return jsonify(erreur=f"statut invalide (attendu : {', '.join(STATUTS_ALERTE)})"), 400
    a.statut = statut
    db.session.commit()
    journaliser("api_statut_alerte", "alerte", a.id, statut)
    return jsonify(s_alerte(a))


@bp.route("/incidents")
@api_login
def incidents():
    q = Incident.query
    if request.args.get("statut"):
        q = q.filter_by(statut=request.args["statut"])
    limite, decalage = _pagination()
    return jsonify(total=q.count(), resultats=[s_incident(i) for i in
                   q.order_by(Incident.cree_le.desc()).offset(decalage).limit(limite).all()])


@bp.route("/incidents/<int:iid>")
@api_login
def incident(iid):
    return jsonify(s_incident(db.get_or_404(Incident, iid)))


@bp.route("/iocs")
@api_login
def iocs():
    return jsonify(resultats=[dict(id=i.id, type=i.type, valeur=i.valeur, menace=i.menace, source=i.source,
                                   confiance=i.confiance, mitre=i.technique_mitre, mitre_nom=mitre.nom(i.technique_mitre))
                              for i in IOC.query.order_by(IOC.id.desc()).all()])


@bp.route("/equipements")
@api_login
def equipements():
    return jsonify(resultats=[dict(id=e.id, nom=e.nom, ip=e.adresse_ip, systeme=e.systeme, etat=e.etat,
                                   derniere_communication=_d(e.derniere_communication))
                              for e in Equipement.query.order_by(Equipement.nom).all()])


@bp.route("/evenements")
@api_login
def evenements():
    q = Evenement.query
    for champ, col in (("ip", Evenement.ip_source), ("utilisateur", Evenement.utilisateur),
                       ("type", Evenement.type_evenement), ("source", Evenement.source)):
        if request.args.get(champ):
            q = q.filter(col == request.args[champ])
    limite, decalage = _pagination()
    return jsonify(total=q.count(), resultats=[dict(id=e.id, horodatage=_d(e.horodatage), source=e.source,
                   type=e.type_evenement, utilisateur=e.utilisateur, ip=e.ip_source, message=e.message,
                   equipement=e.equipement.nom if e.equipement else None)
                   for e in q.order_by(Evenement.horodatage.desc()).offset(decalage).limit(limite).all()])
