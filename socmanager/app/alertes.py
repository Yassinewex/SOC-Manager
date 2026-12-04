from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from sqlalchemy import or_
from . import db
from .models import Alerte, Incident, Evenement, IOC, User, GRAVITES, STATUTS_ALERTE
from . import mitre
from .utils import roles_requis, journaliser, utilisateurs_assignables

bp = Blueprint("alertes", __name__, url_prefix="/alertes")
EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")

@bp.route("/")
@login_required
def liste():
    q = Alerte.query
    gravite = request.args.get("gravite", "")
    statut = request.args.get("statut", "")
    recherche = request.args.get("q", "").strip()
    date = request.args.get("date", "").strip()
    if gravite:
        q = q.filter_by(gravite=gravite)
    if statut:
        q = q.filter_by(statut=statut)
    if recherche:
        like = f"%{recherche}%"
        q = q.filter(or_(Alerte.ip_concernee.like(like),
                         Alerte.utilisateur_concerne.like(like),
                         Alerte.description.like(like)))
    if date:
        try:
            d = datetime.strptime(date, "%Y-%m-%d")
            q = q.filter(Alerte.horodatage >= d, Alerte.horodatage < d + timedelta(days=1))
        except ValueError:
            flash("Format de date invalide (AAAA-MM-JJ).", "warning")
    alertes = q.order_by(Alerte.horodatage.desc()).limit(300).all()
    incidents = Incident.query.filter(Incident.statut != "cloture").order_by(Incident.id.desc()).all()
    return render_template("alertes.html", alertes=alertes, incidents=incidents,
                           gravites=GRAVITES, statuts=STATUTS_ALERTE,
                           f=dict(gravite=gravite, statut=statut, q=recherche, date=date))

@bp.route("/<int:aid>")
@login_required
def detail(aid):
    a = db.get_or_404(Alerte, aid)
    precedents = []
    if a.ip_concernee:
        precedents = (Evenement.query.filter_by(ip_source=a.ip_concernee)
                      .order_by(Evenement.horodatage.desc()).limit(20).all())
    autres = []
    if a.ip_concernee:
        autres = (Alerte.query.filter(Alerte.ip_concernee == a.ip_concernee, Alerte.id != a.id)
                  .order_by(Alerte.horodatage.desc()).limit(10).all())
    incidents = Incident.query.filter(Incident.statut != "cloture").order_by(Incident.id.desc()).all()
    return render_template("alerte_detail.html", a=a, precedents=precedents, autres=autres,
                           incidents=incidents, gravites=GRAVITES, statuts=STATUTS_ALERTE,
                           users=utilisateurs_assignables())

@bp.route("/<int:aid>/qualifier", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def qualifier(aid):
    a = db.get_or_404(Alerte, aid)
    f = request.form
    if f.get("gravite") in GRAVITES:
        a.gravite = f["gravite"]
    if f.get("statut") in STATUTS_ALERTE:
        a.statut = f["statut"]
    try:
        a.technique_mitre = mitre.normaliser(f.get("technique_mitre"))
    except ValueError as e:
        flash(str(e), "warning")
        return redirect(url_for("alertes.detail", aid=a.id))
    a.analyse = f.get("analyse", "").strip() or None
    a.decision = f.get("decision", "").strip() or None
    a.assignee_id = int(f["assignee_id"]) if f.get("assignee_id") else None
    db.session.commit()
    journaliser("qualification_alerte", "alerte", a.id, f"statut={a.statut}, gravité={a.gravite}")
    flash("Fiche d'analyse enregistrée.", "success")
    return redirect(url_for("alertes.detail", aid=a.id))

@bp.route("/creer-incident", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def creer_incident():
    ids = [int(i) for i in request.form.getlist("alerte_ids")]
    alertes = Alerte.query.filter(Alerte.id.in_(ids)).all() if ids else []
    if not alertes:
        flash("Sélectionnez au moins une alerte.", "warning")
        return redirect(request.referrer or url_for("alertes.liste"))
    ordre = {g: i for i, g in enumerate(GRAVITES)}
    priorite = max((a.gravite for a in alertes), key=lambda g: ordre.get(g, 0))
    titre = request.form.get("titre", "").strip() or f"Incident — {alertes[0].description[:80]}"
    inc = Incident(titre=titre, description=alertes[0].description, priorite=priorite,
                   createur_id=current_user.id, assignee_id=current_user.id)
    inc.alertes = alertes
    for a in alertes:
        a.statut = "en_analyse"
    db.session.add(inc)
    db.session.commit()
    journaliser("creation_incident", "incident", inc.id, f"alertes={[a.id for a in alertes]}")
    flash(f"Incident #{inc.id} créé à partir de {len(alertes)} alerte(s).", "success")
    return redirect(url_for("incidents.detail", iid=inc.id))

@bp.route("/associer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def associer():
    ids = [int(i) for i in request.form.getlist("alerte_ids")]
    inc = db.session.get(Incident, int(request.form.get("incident_id") or 0))
    if not inc or not ids:
        flash("Sélectionnez des alertes et un incident.", "warning")
        return redirect(request.referrer or url_for("alertes.liste"))
    for a in Alerte.query.filter(Alerte.id.in_(ids)).all():
        if a not in inc.alertes:
            inc.alertes.append(a)
        a.statut = "en_analyse"
    db.session.commit()
    journaliser("association_alertes", "incident", inc.id, f"alertes={ids}")
    flash(f"Alertes associées à l'incident #{inc.id}.", "success")
    return redirect(url_for("incidents.detail", iid=inc.id))

@bp.route("/<int:aid>/promouvoir-ioc", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def promouvoir_ioc(aid):
    a = db.get_or_404(Alerte, aid)
    if not a.ip_concernee:
        flash("Aucune IP associée à cette alerte.", "warning")
        return redirect(url_for("alertes.detail", aid=aid))
    ioc = IOC.query.filter_by(valeur=a.ip_concernee).first()
    if not ioc:
        ioc = IOC(
            type="ip",
            valeur=a.ip_concernee,
            menace=a.description[:120],
            source=a.source_detection or "siem",
            confiance=90,
            technique_mitre=a.technique_mitre,
            description=f"Promu depuis l'alerte #{a.id}",
        )
        db.session.add(ioc)
    if ioc not in a.iocs:
        a.iocs.append(ioc)
    db.session.commit()
    journaliser("promotion_ioc_alerte", "alerte", a.id, a.ip_concernee)
    flash(f"IP {a.ip_concernee} enregistrée dans la base Threat Intelligence et liée à l'alerte.", "success")
    return redirect(url_for("alertes.detail", aid=aid))
