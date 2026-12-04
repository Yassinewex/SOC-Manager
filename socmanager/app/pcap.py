import hashlib
import json
from flask import Blueprint, render_template, request, flash, redirect, url_for
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from . import db
from .models import FluxReseau, Incident, ActionNIST, Capture
from .pcap_analyzer import analyser, PcapErreur
from . import ids
from .utils import roles_requis, journaliser

bp = Blueprint("pcap", __name__, url_prefix="/pcap")
EDITEURS = ("analyste_l1", "analyste_l2", "responsable_soc")


def _json_defaut(o):
    return o.isoformat() if hasattr(o, "isoformat") else str(o)


@bp.route("/", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        file = request.files.get("pcap_file")
        if not file or not (file.filename or "").lower().endswith((".pcap", ".pcapng")):
            flash("Veuillez choisir un fichier .pcap ou .pcapng valide.", "warning")
            return redirect(url_for("pcap.upload"))
        data = file.read()
        if len(data) > 50 * 1024 * 1024:
            flash("Fichier trop volumineux (max 50 Mo).", "danger")
            return redirect(url_for("pcap.upload"))
        sha = hashlib.sha256(data).hexdigest()
        deja = Capture.query.filter_by(sha256=sha).first()
        if deja:
            flash(f"Cette capture a déjà été analysée le {deja.analyse_le:%d/%m/%Y %H:%M} : résultat conservé ci-dessous.",
                  "info")
            return redirect(url_for("pcap.detail_capture", cid=deja.id))
        try:
            result = analyser(data)
        except PcapErreur as e:
            flash(f"Erreur PCAP : {e}", "danger")
            return redirect(url_for("pcap.upload"))
        nom = secure_filename(file.filename) or "capture.pcap"
        resume = dict(result["resume"])
        if request.form.get("tshark") and ids.tshark_disponible():
            try:
                resume["tshark"] = ids.hierarchie_tshark(data)
            except Exception as e:  # outil externe : on n'interrompt jamais l'analyse
                resume["tshark"] = f"TShark indisponible : {e}"
        cap = Capture(nom=nom, type="pcap", sha256=sha, nb_paquets=resume["nb_paquets"], nb_flux=resume["nb_flux"],
                      nb_suspects=resume["nb_flux_suspects"], auteur_id=current_user.id,
                      resume=json.dumps(resume, default=_json_defaut))
        db.session.add(cap)
        db.session.flush()
        for f in result["flux"]:
            db.session.add(FluxReseau(fichier_source=nom, capture_id=cap.id, protocole=f["protocole"],
                                      ip_src=f["ip_src"], ip_dst=f["ip_dst"], port_src=f["port_src"],
                                      port_dst=f["port_dst"], service=f["service"], nb_paquets=f["nb_paquets"],
                                      nb_octets=f["nb_octets"], suspect=f["suspect"], motif=f["motif"]))
        nb_ids = 0
        if request.form.get("suricata") and ids.suricata_disponible():
            try:
                nb_ids = ids.importer_eve(ids.executer_suricata(data), f"suricata:{nom}", cap)
                flash(f"Suricata a rejoué la capture : {nb_ids} alerte(s) IDS importée(s).", "success")
            except Exception as e:
                flash(f"Suricata indisponible : {e}", "warning")
        db.session.commit()
        journaliser("analyse_pcap", "capture", cap.id, f"{nom} ({cap.nb_flux} flux, {cap.nb_suspects} suspects)")
        flash(f"Capture analysée et enregistrée : {cap.nb_flux} flux ({cap.nb_suspects} suspects).", "success")
        return redirect(url_for("pcap.detail_capture", cid=cap.id))

    captures = Capture.query.order_by(Capture.analyse_le.desc()).all()
    suspects = (FluxReseau.query.filter_by(suspect=True)
                .order_by(FluxReseau.analyse_le.desc()).limit(100).all())
    return render_template("pcap.html", captures=captures, flux_enregistres=suspects,
                           suricata_ok=ids.suricata_disponible(), tshark_ok=ids.tshark_disponible())


@bp.route("/captures/<int:cid>")
@login_required
def detail_capture(cid):
    cap = db.get_or_404(Capture, cid)
    resume = json.loads(cap.resume) if cap.resume else {}
    flux = (FluxReseau.query.filter_by(capture_id=cid)
            .order_by(FluxReseau.suspect.desc(), FluxReseau.nb_paquets.desc()).limit(500).all())
    return render_template("pcap_capture.html", cap=cap, resume=resume, flux=flux)


@bp.route("/captures/<int:cid>/supprimer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def supprimer_capture(cid):
    cap = db.get_or_404(Capture, cid)
    nom = cap.nom
    db.session.delete(cap)
    db.session.commit()
    journaliser("suppression_capture", "capture", cid, nom)
    flash("Capture supprimée : vous pouvez la réimporter.", "success")
    return redirect(url_for("pcap.upload"))


@bp.route("/importer-suricata", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def importer_suricata():
    fichier = request.files.get("eve_file")
    if not fichier or not fichier.filename:
        flash("Sélectionnez un fichier Suricata (eve.json).", "warning")
        return redirect(url_for("pcap.upload"))
    nom = secure_filename(fichier.filename) or "eve.json"
    brut = fichier.read()
    sha = hashlib.sha256(brut).hexdigest()
    deja = Capture.query.filter_by(sha256=sha).first()
    if deja:
        flash(f"Ce fichier Suricata a déjà été importé le {deja.analyse_le:%d/%m/%Y %H:%M} (aucun doublon créé).", "info")
        return redirect(url_for("pcap.detail_capture", cid=deja.id))
    cap = Capture(nom=nom, type="suricata", sha256=sha, auteur_id=current_user.id)
    db.session.add(cap)
    db.session.flush()
    n = ids.importer_eve(brut.decode("utf-8", errors="replace"), nom, cap)
    cap.nb_flux = cap.nb_suspects = n
    cap.resume = json.dumps({"format": "eve.json", "nb_alertes": n})
    db.session.commit()
    journaliser("import_suricata", "capture", cap.id, f"{n} alertes depuis {nom}")
    flash(f"{n} détection(s) Suricata importée(s) (flux + alertes SIEM).", "success")
    return redirect(url_for("pcap.detail_capture", cid=cap.id))


@bp.route("/flux/<int:fid>/creer-incident", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def creer_incident_depuis_flux(fid):
    flux = db.get_or_404(FluxReseau, fid)
    if flux.incident_id:
        return redirect(url_for("incidents.detail", iid=flux.incident_id))
    inc = Incident(
        titre=f"Trafic réseau suspect : {flux.ip_src} → {flux.ip_dst}:{flux.port_dst or '*'} ({flux.protocole})",
        description=f"Détecté dans {flux.fichier_source}.\nMotif : {flux.motif or 'Comportement anormal'}.",
        priorite="elevee" if flux.suspect else "moyenne", phase_nist="detection_analyse",
        createur_id=current_user.id, assignee_id=current_user.id)
    db.session.add(inc)
    db.session.flush()
    db.session.add(ActionNIST(
        incident_id=inc.id, phase="detection_analyse",
        description=f"Analyser le flux {flux.protocole} {flux.ip_src} -> {flux.ip_dst}:{flux.port_dst or '*'}",
        responsable_id=current_user.id, statut="en_cours"))
    flux.incident_id = inc.id
    db.session.commit()
    journaliser("creation_incident_pcap", "incident", inc.id, f"depuis flux #{flux.id}")
    flash(f"Incident #{inc.id} créé à partir du flux réseau.", "success")
    return redirect(url_for("incidents.detail", iid=inc.id))
