from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from . import db
from .models import User, ROLES, Historique
from .security import mot_de_passe_valide
from .utils import roles_requis, journaliser
from .stats import indicateurs

bp = Blueprint("main", __name__)

@bp.route("/")
@login_required
def tableau_de_bord():
    return render_template("dashboard.html", s=indicateurs(current_user))

@bp.route("/utilisateurs")
@login_required
@roles_requis("admin")
def utilisateurs():
    return render_template("utilisateurs.html", users=User.query.order_by(User.id).all(), roles=ROLES)

@bp.route("/utilisateurs/creer", methods=["POST"])
@login_required
@roles_requis("admin")
def creer_utilisateur():
    f = request.form
    if f.get("role") not in ROLES:
        flash("Rôle invalide.", "danger")
    elif mot_de_passe_valide(f.get("password")):
        flash(mot_de_passe_valide(f.get("password")), "danger")
    elif User.query.filter((User.username == f["username"]) | (User.email == f["email"])).first():
        flash("Nom d'utilisateur ou e-mail déjà utilisé.", "danger")
    else:
        u = User(username=f["username"], nom_complet=f["nom_complet"], email=f["email"], role=f["role"])
        u.set_password(f["password"])
        db.session.add(u)
        db.session.commit()
        journaliser("creation_utilisateur", "user", u.id, f"rôle={u.role}")
        flash("Utilisateur créé.", "success")
    return redirect(url_for("main.utilisateurs"))

@bp.route("/utilisateurs/<int:uid>/basculer", methods=["POST"])
@login_required
@roles_requis("admin")
def basculer_utilisateur(uid):
    u = db.get_or_404(User, uid)
    if u.id == current_user.id:
        flash("Vous ne pouvez pas désactiver votre propre compte.", "warning")
    else:
        u.actif = not u.actif
        db.session.commit()
        journaliser("activation_utilisateur" if u.actif else "desactivation_utilisateur", "user", u.id)
    return redirect(url_for("main.utilisateurs"))

@bp.route("/historique")
@login_required
@roles_requis("admin", "responsable_soc")
def historique():
    lignes = Historique.query.order_by(Historique.horodatage.desc()).limit(200).all()
    return render_template("historique.html", lignes=lignes)

@bp.app_errorhandler(403)
def interdit(e):
    return render_template("403.html"), 403

@bp.route("/health")
def health():
    return {"status": "ok", "service": "SOCManager"}, 200
