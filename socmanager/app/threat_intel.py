from flask import Blueprint, render_template, request, flash, redirect, url_for, current_app
from flask_login import login_required, current_user
from sqlalchemy import or_
from . import db, mitre, misp_client
from .models import IOC, Alerte
from .utils import roles_requis, journaliser

bp = Blueprint("threat_intel", __name__, url_prefix="/iocs")
EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")
TYPES_IOC = ("ip", "domain", "hash", "url")


def _alertes_correspondantes(ioc):
    like = f"%{ioc.valeur}%"
    return Alerte.query.filter(or_(Alerte.ip_concernee == ioc.valeur, Alerte.description.like(like)))


def _correler(ioc):
    nb = 0
    for a in _alertes_correspondantes(ioc).all():
        if ioc not in a.iocs:
            a.iocs.append(ioc)
            nb += 1
        if ioc.technique_mitre and not a.technique_mitre:
            a.technique_mitre = ioc.technique_mitre
    db.session.commit()
    return nb


def _page(misp=None):
    iocs = IOC.query.order_by(IOC.cree_le.desc()).all()
    correspondances = {i.id: _alertes_correspondantes(i).count() for i in iocs}
    return render_template("iocs.html", iocs=iocs, correspondances=correspondances, misp=misp,
                           misp_mode=misp_client.mode(current_app.config))


@bp.route("/", methods=["GET", "POST"])
@login_required
def liste():
    if request.method == "POST":
        if current_user.role == "admin":
            flash("Les administrateurs ne peuvent pas ajouter d'IOC.", "warning")
        else:
            f = request.form
            type_ioc = f.get("type")
            valeur = f.get("valeur", "").strip()
            if type_ioc not in TYPES_IOC or not valeur:
                flash("Type et valeur de l'IOC obligatoires.", "warning")
            elif IOC.query.filter_by(valeur=valeur).first():
                flash("Cet IOC existe déjà.", "warning")
            else:
                try:
                    technique = mitre.normaliser(f.get("technique_mitre"))
                except ValueError as e:
                    flash(str(e), "warning")
                    return _page()
                try:
                    conf = max(0, min(100, int(f.get("confiance") or 85)))
                except ValueError:
                    conf = 85
                ioc = IOC(type=type_ioc, valeur=valeur, menace=f.get("menace", "").strip() or None,
                          source=f.get("source", "manuel").strip() or "manuel", confiance=conf,
                          tactique_mitre=f.get("tactique_mitre", "").strip() or mitre.tactique(technique) or None,
                          technique_mitre=technique, description=f.get("description", "").strip() or None)
                db.session.add(ioc)
                db.session.commit()
                journaliser("ajout_ioc", "ioc", ioc.id, valeur)
                flash("IOC enrichi ajouté avec succès.", "success")
    return _page()


@bp.route("/<int:iid>/correler", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def correler(iid):
    ioc = db.get_or_404(IOC, iid)
    nb = _correler(ioc)
    journaliser("correlation_ioc", "ioc", ioc.id, f"{nb} alertes liées")
    flash(f"Corrélation terminée : {nb} nouvelle(s) alerte(s) associée(s) à {ioc.valeur}.", "success")
    return redirect(url_for("threat_intel.liste"))


@bp.route("/misp", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def misp_recherche():
    valeur = request.form.get("valeur", "").strip()
    try:
        resultats = misp_client.rechercher(valeur, current_app.config)
    except misp_client.MispErreur as e:
        flash(str(e), "danger")
        return redirect(url_for("threat_intel.liste"))
    for r in resultats:
        r["deja"] = IOC.query.filter_by(valeur=r["valeur"]).first() is not None
    journaliser("recherche_misp", "ioc", None, f"{valeur} -> {len(resultats)} résultat(s)")
    return _page(misp=dict(valeur=valeur, resultats=resultats))


@bp.route("/misp/importer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def misp_importer():
    f = request.form
    valeur, type_ioc = f.get("valeur", "").strip(), f.get("type")
    if not valeur or type_ioc not in TYPES_IOC:
        flash("IOC MISP invalide.", "warning")
        return redirect(url_for("threat_intel.liste"))
    ioc = IOC.query.filter_by(valeur=valeur).first()
    if not ioc:
        technique = (f.get("technique") or "").strip().upper() or None
        technique = technique if technique and mitre.RE_TECH.match(technique) else None
        ioc = IOC(type=type_ioc, valeur=valeur, source="misp", confiance=int(f.get("confiance") or 80),
                  menace=(f.get("evenement_info") or "")[:150] or None, technique_mitre=technique,
                  tactique_mitre=mitre.tactique(technique) or None,
                  description=f"MISP événement #{f.get('evenement_id')} — {f.get('commentaire', '')}"[:500])
        db.session.add(ioc)
        db.session.commit()
        journaliser("import_ioc_misp", "ioc", ioc.id, valeur)
    nb = _correler(ioc)
    flash(f"IOC {valeur} importé depuis MISP ; {nb} alerte(s) corrélée(s).", "success")
    return redirect(url_for("threat_intel.liste"))
