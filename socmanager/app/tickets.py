from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from . import db
from .models import Ticket, Incident, GRAVITES
from .utils import roles_requis, journaliser, utilisateurs_assignables

bp = Blueprint("tickets", __name__, url_prefix="/tickets")
EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")
STATUTS = {"ouvert": "Ouvert", "en_cours": "En cours", "termine": "Terminé"}

@bp.route("/")
@login_required
def liste():
    mes = request.args.get("mes") == "1"
    q = Ticket.query
    if mes:
        q = q.filter_by(assignee_id=current_user.id)
    return render_template("tickets.html", tickets=q.order_by(Ticket.cree_le.desc()).all(),
                           statuts=STATUTS, gravites=GRAVITES, mes=mes,
                           users=utilisateurs_assignables(),
                           incidents=Incident.query.order_by(Incident.id.desc()).all())

@bp.route("/creer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def creer():
    f = request.form
    t = Ticket(titre=f["titre"].strip(), description=f.get("description", "").strip(),
               priorite=f.get("priorite") if f.get("priorite") in GRAVITES else "moyenne",
               incident_id=int(f["incident_id"]) if f.get("incident_id") else None,
               assignee_id=int(f["assignee_id"]) if f.get("assignee_id") else None)
    db.session.add(t)
    db.session.commit()
    journaliser("creation_ticket", "ticket", t.id, t.titre)
    flash("Ticket créé.", "success")
    return redirect(url_for("tickets.liste"))

@bp.route("/<int:tid>/statut", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def changer_statut(tid):
    t = db.get_or_404(Ticket, tid)
    if request.form.get("statut") in STATUTS:
        journaliser("changement_statut", "ticket", tid, f"{t.statut} → {request.form['statut']}")
        t.statut = request.form["statut"]
        db.session.commit()
    return redirect(url_for("tickets.liste"))
