import os
from datetime import datetime
from flask import (Blueprint, render_template, redirect, url_for, request, flash,
                   current_app, send_from_directory)
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from . import db
from .models import (Incident, Commentaire, Piece, Historique, User, IOC,
                     GRAVITES, STATUTS_INCIDENT)
from . import mitre
from .utils import roles_requis, journaliser, utilisateurs_assignables
from . import nist

bp = Blueprint("incidents", __name__, url_prefix="/incidents")
EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")
LIBELLES = {"nouveau": "Nouveau", "en_investigation": "En investigation",
            "escalade": "Escaladé", "resolu": "Résolu", "cloture": "Clôturé"}

@bp.route("/")
@login_required
def liste():
    statut = request.args.get("statut", "")
    mes = request.args.get("mes") == "1"
    q = Incident.query
    if statut:
        q = q.filter_by(statut=statut)
    if mes:
        q = q.filter_by(assignee_id=current_user.id)
    incidents = q.order_by(Incident.cree_le.desc()).all()
    return render_template("incidents.html", incidents=incidents, statuts=STATUTS_INCIDENT,
                           libelles=LIBELLES, f=dict(statut=statut, mes=mes))

@bp.route("/<int:iid>")
@login_required
def detail(iid):
    inc = db.get_or_404(Incident, iid)
    histo = (Historique.query.filter_by(objet="incident", objet_id=iid)
             .order_by(Historique.horodatage.desc()).all())
    # Threat Intelligence de l'incident : IOC liés directement, via ses alertes ou ses flux ; techniques ATT&CK
    iocs = {i.id: i for i in list(inc.iocs_associes) + list(inc.iocs)}
    for a in inc.alertes:
        iocs.update({i.id: i for i in a.iocs})
    techniques = {a.technique_mitre for a in inc.alertes if a.technique_mitre}
    techniques |= {i.technique_mitre for i in iocs.values() if i.technique_mitre}
    return render_template("incident_detail.html", inc=inc, histo=histo,
                           iocs_incident=sorted(iocs.values(), key=lambda i: i.id),
                           iocs_libres=[i for i in IOC.query.order_by(IOC.valeur).all() if i.id not in iocs],
                           techniques=sorted(techniques), mitre=mitre,
                           statuts=STATUTS_INCIDENT, libelles=LIBELLES, gravites=GRAVITES,
                           users=utilisateurs_assignables(),
                           nist=nist.synthese(inc), phases_nist=nist.PHASES_LIBELLES,
                           statuts_action=nist.STATUTS_ACTION,
                           l2=User.query.filter_by(role="analyste_l2", actif=True).all())

@bp.route("/<int:iid>/mettre-a-jour", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def mettre_a_jour(iid):
    inc = db.get_or_404(Incident, iid)
    f = request.form
    nouveau = f.get("statut")
    if nouveau in STATUTS_INCIDENT and nouveau != inc.statut:
        if nouveau == "cloture":
            if current_user.role != "responsable_soc":
                flash("Seul le Responsable SOC peut clôturer un incident (validation).", "danger")
                return redirect(url_for("incidents.detail", iid=iid))
            if inc.statut != "resolu":
                flash("L'incident doit d'abord être au statut « Résolu ».", "warning")
                return redirect(url_for("incidents.detail", iid=iid))
            probleme = nist.verification_cloture(inc)
            if probleme:
                flash(f"Clôture impossible : {probleme}", "warning")
                return redirect(url_for("incidents.detail", iid=iid))
            inc.cloture_le = datetime.utcnow()
        journaliser("changement_statut", "incident", iid, f"{inc.statut} → {nouveau}")
        inc.statut = nouveau
    if f.get("priorite") in GRAVITES and f["priorite"] != inc.priorite:
        journaliser("changement_priorite", "incident", iid, f"{inc.priorite} → {f['priorite']}")
        inc.priorite = f["priorite"]
    for champ in ("assignee_id", "responsable_id"):
        if champ not in f:
            continue
        val = nist._entier(f.get(champ)) if f.get(champ) else None
        if val is not None and not nist._utilisateur_assignable(val):
            flash("Utilisateur invalide (inexistant, désactivé ou administrateur).", "warning")
            continue
        if val != getattr(inc, champ):
            setattr(inc, champ, val)
            journaliser(f"changement_{champ[:-3]}", "incident", iid, f"utilisateur={val}")
    db.session.commit()
    flash("Incident mis à jour.", "success")
    return redirect(url_for("incidents.detail", iid=iid))

@bp.route("/<int:iid>/escalader", methods=["POST"])
@login_required
@roles_requis("analyste_l1", "analyste_l2", "responsable_soc")
def escalader(iid):
    inc = db.get_or_404(Incident, iid)
    cible = db.session.get(User, nist._entier(request.form.get("assignee_id")) or 0)
    if not cible or cible.role != "analyste_l2":
        flash("Choisissez un analyste L2 pour l'escalade.", "warning")
    else:
        inc.statut, inc.assignee_id = "escalade", cible.id
        db.session.add(Commentaire(incident_id=iid, auteur_id=current_user.id,
                                   texte=f"Escalade vers {cible.nom_complet} (L2)."))
        db.session.commit()
        journaliser("escalade", "incident", iid, f"vers {cible.username}")
        flash("Incident escaladé vers le niveau L2.", "success")
    return redirect(url_for("incidents.detail", iid=iid))

@bp.route("/<int:iid>/commenter", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def commenter(iid):
    db.get_or_404(Incident, iid)
    texte = request.form.get("texte", "").strip()
    if texte:
        db.session.add(Commentaire(incident_id=iid, auteur_id=current_user.id, texte=texte))
        db.session.commit()
        journaliser("commentaire", "incident", iid)
    return redirect(url_for("incidents.detail", iid=iid))

def _dossier(iid):
    d = os.path.join(current_app.instance_path, "uploads", str(iid))
    os.makedirs(d, exist_ok=True)
    return d

@bp.route("/<int:iid>/piece", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def ajouter_piece(iid):
    db.get_or_404(Incident, iid)
    fichier = request.files.get("fichier")
    if not fichier or not fichier.filename:
        flash("Aucun fichier sélectionné.", "warning")
    else:
        nom = secure_filename(fichier.filename) or "preuve"
        ext = nom.rsplit(".", 1)[-1].lower() if "." in nom else ""
        autorisees = current_app.config.get("ALLOWED_EXTENSIONS", set())
        if ext not in autorisees:
            flash(f"Extension non autorisée (.{ext}).", "danger")
            return redirect(url_for("incidents.detail", iid=iid))
        stockage = f"{int(datetime.utcnow().timestamp())}_{nom}"
        fichier.save(os.path.join(_dossier(iid), stockage))
        p = Piece(incident_id=iid, nom_fichier=nom, chemin=stockage, ajoute_par_id=current_user.id)
        db.session.add(p)
        db.session.commit()
        journaliser("ajout_preuve", "incident", iid, nom)
        flash("Preuve ajoutée.", "success")
    return redirect(url_for("incidents.detail", iid=iid))

@bp.route("/piece/<int:pid>")
@login_required
def telecharger_piece(pid):
    p = db.get_or_404(Piece, pid)
    return send_from_directory(_dossier(p.incident_id), p.chemin,
                               as_attachment=True, download_name=p.nom_fichier)


@bp.route("/<int:iid>/ioc/lier", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def lier_ioc(iid):
    inc = db.get_or_404(Incident, iid)
    ioc = db.session.get(IOC, int(request.form.get("ioc_id") or 0))
    if not ioc:
        flash("Choisissez un IOC.", "warning")
        return redirect(url_for("incidents.detail", iid=iid))
    if ioc not in inc.iocs_associes:
        inc.iocs_associes.append(ioc)
    conclusion = request.form.get("conclusion", "").strip()
    if conclusion:
        t = f"Conclusion Threat Intelligence sur {ioc.valeur} ({ioc.type}) : {conclusion}"
        if ioc.technique_mitre:
            t += f" — ATT&CK {mitre.libelle(ioc.technique_mitre)}"
        db.session.add(Commentaire(incident_id=iid, auteur_id=current_user.id, texte=t))
    db.session.commit()
    journaliser("association_ioc", "incident", iid, ioc.valeur)
    flash(f"IOC {ioc.valeur} associé à l'incident.", "success")
    return redirect(url_for("incidents.detail", iid=iid))


@bp.route("/<int:iid>/ioc/<int:ioc_id>/delier", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def delier_ioc(iid, ioc_id):
    inc = db.get_or_404(Incident, iid)
    ioc = db.get_or_404(IOC, ioc_id)
    if ioc in inc.iocs_associes:
        inc.iocs_associes.remove(ioc)
        db.session.commit()
        journaliser("dissociation_ioc", "incident", iid, ioc.valeur)
    return redirect(url_for("incidents.detail", iid=iid))
