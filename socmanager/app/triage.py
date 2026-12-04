"""Module 7 — triage et qualification des alertes (poste de travail de l'analyste L1)."""
from flask import Blueprint, render_template, request, flash, redirect, url_for
from flask_login import login_required, current_user
from sqlalchemy import case
from . import db, mitre
from .models import Alerte, User, GRAVITES
from .utils import roles_requis, journaliser

bp = Blueprint("triage", __name__, url_prefix="/triage")
EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")
ORDRE = case({g: i for i, g in enumerate(reversed(GRAVITES))}, value=Alerte.gravite, else_=9)


@bp.route("/")
@login_required
@roles_requis(*EDITEURS)
def file():
    nouvelles = (Alerte.query.filter_by(statut="nouvelle")
                 .order_by(ORDRE, Alerte.horodatage.desc()).limit(100).all())
    mes = (Alerte.query.filter(Alerte.assignee_id == current_user.id, Alerte.statut == "en_analyse")
           .order_by(ORDRE, Alerte.horodatage.desc()).all())
    return render_template("triage.html", nouvelles=nouvelles, mes=mes,
                           l2=User.query.filter_by(role="analyste_l2", actif=True).all(),
                           suggestion=mitre.suggerer)


@bp.route("/<int:aid>/action", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def action(aid):
    a = db.get_or_404(Alerte, aid)
    f = request.form
    act = f.get("action")
    note = f.get("analyse", "").strip()
    if act == "prendre":
        a.statut, a.assignee_id = "en_analyse", current_user.id
        journaliser("triage_prise_en_charge", "alerte", a.id)
        flash(f"Alerte #{a.id} prise en charge.", "success")
    elif act == "faux_positif":
        if not note:
            flash("Justifiez le faux positif dans le champ d'analyse.", "warning")
            return redirect(url_for("triage.file"))
        a.statut, a.analyse, a.decision = "faux_positif", note, "Classée faux positif au triage"
        a.assignee_id = current_user.id
        journaliser("triage_faux_positif", "alerte", a.id, note[:100])
        flash(f"Alerte #{a.id} classée faux positif.", "success")
    elif act == "transferer":
        cible = db.session.get(User, int(f.get("assignee_id") or 0))
        if not cible or cible.role != "analyste_l2":
            flash("Choisissez un analyste L2 pour le transfert.", "warning")
            return redirect(url_for("triage.file"))
        a.statut, a.assignee_id = "en_analyse", cible.id
        a.analyse = (note or a.analyse or "Transférée pour investigation approfondie.")
        a.decision = f"Transférée à {cible.nom_complet} (L2) par {current_user.nom_complet}"
        journaliser("triage_transfert_l2", "alerte", a.id, cible.username)
        flash(f"Alerte #{a.id} transférée à {cible.nom_complet} (L2).", "success")
    elif act == "traitee":
        a.statut, a.decision = "traitee", note or "Traitée"
        journaliser("triage_traitee", "alerte", a.id)
        flash(f"Alerte #{a.id} marquée traitée.", "success")
    else:
        flash("Action inconnue.", "danger")
    db.session.commit()
    return redirect(url_for("triage.file"))
