from app import db
from app.models import Incident, ActionNIST, User, Historique

P = "/incidents/1/nist"


def ajouter(c, phase, desc="Action", **extra):
    return c.post(P, data={"phase": phase, "description": desc, **extra}, follow_redirects=True)


def uid(nom):
    return User.query.filter_by(username=nom).one().id


def valider_phase(l1, mgr, phase):
    """Crée une action, la réalise (L1) puis la valide (responsable)."""
    ajouter(l1, phase, f"A-{phase}")
    a = ActionNIST.query.filter_by(phase=phase).order_by(ActionNIST.id.desc()).first()
    l1.post(f"{P}/action/{a.id}", data={"statut": "realisee", "preuve": "log ok"})
    mgr.post(f"{P}/action/{a.id}", data={"statut": "validee", "preuve": "log ok"})
    return a.id


def test_ajout_action_et_validation_phase(app, connecte):
    c = connecte("l1")
    ajouter(c, "detection_analyse", "Qualifier l'alerte")
    assert ActionNIST.query.count() == 1
    assert ActionNIST.query.one().responsable_id == uid("l1")


def test_phase_invalide_ou_description_vide(app, connecte):
    c = connecte("l1")
    ajouter(c, "n_importe_quoi", "x")
    ajouter(c, "confinement", "   ")
    assert ActionNIST.query.count() == 0


def test_responsable_invalide_rejete(app, connecte):
    c = connecte("l1")
    ajouter(c, "confinement", "x", responsable_id="abc")
    ajouter(c, "confinement", "x", responsable_id="9999")
    ajouter(c, "confinement", "x", responsable_id=str(uid("adm")))  # admin non assignable
    assert ActionNIST.query.count() == 0


def test_validation_reservee_au_responsable_et_preuve_requise(app, connecte):
    l1, mgr = connecte("l1"), connecte("mgr")
    ajouter(l1, "confinement", "Isoler la machine")
    aid = ActionNIST.query.one().id
    l1.post(f"{P}/action/{aid}", data={"statut": "validee", "preuve": "ok"})
    assert ActionNIST.query.one().statut == "a_faire"          # L1 ne valide pas
    mgr.post(f"{P}/action/{aid}", data={"statut": "validee", "preuve": ""})
    assert ActionNIST.query.one().statut == "a_faire"          # preuve obligatoire
    l1.post(f"{P}/action/{aid}", data={"statut": "realisee", "preuve": "isolé via pare-feu"})
    assert ActionNIST.query.one().statut == "realisee"
    mgr.post(f"{P}/action/{aid}", data={"statut": "validee", "preuve": "isolé via pare-feu"})
    assert ActionNIST.query.one().statut == "validee"
    assert Historique.query.filter_by(action="validation_action_nist").count() == 1


def test_action_validee_verrouillee_pour_l1(app, connecte):
    l1, mgr = connecte("l1"), connecte("mgr")
    aid = valider_phase(l1, mgr, "confinement")
    l1.post(f"{P}/action/{aid}", data={"statut": "a_faire", "preuve": "x"})
    assert db.session.get(ActionNIST, aid).statut == "validee"


def test_progression_de_phase_controlee(app, connecte):
    l1, mgr = connecte("l1"), connecte("mgr")
    inc = db.session.get(Incident, 1)
    assert inc.phase_nist == "detection_analyse"
    l1.post(f"{P}/phase", data={"phase": "confinement"})
    assert db.session.get(Incident, 1).phase_nist == "detection_analyse"   # aucune action
    valider_phase(l1, mgr, "detection_analyse")
    l1.post(f"{P}/phase", data={"phase": "confinement"})
    assert db.session.get(Incident, 1).phase_nist == "confinement"
    l1.post(f"{P}/phase", data={"phase": "retour_experience"})              # saut interdit
    assert db.session.get(Incident, 1).phase_nist == "confinement"
    l1.post(f"{P}/phase", data={"phase": "inconnue"})
    assert db.session.get(Incident, 1).phase_nist == "confinement"


def test_cloture_exige_dossier_nist_complet(app, connecte):
    l1, mgr = connecte("l1"), connecte("mgr")
    mgr.post("/incidents/1/mettre-a-jour", data={"statut": "resolu"})
    mgr.post("/incidents/1/mettre-a-jour", data={"statut": "cloture"})
    assert db.session.get(Incident, 1).statut == "resolu"                  # NIST incomplet
    for phase in ["detection_analyse", "confinement", "eradication_recuperation"]:
        valider_phase(l1, mgr, phase)
        l1.post(f"{P}/phase", data={"phase": {"detection_analyse": "confinement",
                "confinement": "eradication_recuperation",
                "eradication_recuperation": "retour_experience"}[phase]})
    mgr.post("/incidents/1/mettre-a-jour", data={"statut": "cloture"})
    assert db.session.get(Incident, 1).statut == "resolu"                  # pas d'action REX
    valider_phase(l1, mgr, "retour_experience")
    mgr.post("/incidents/1/mettre-a-jour", data={"statut": "cloture"})
    inc = db.session.get(Incident, 1)
    assert inc.statut == "cloture" and inc.cloture_le is not None
    ajouter(l1, "confinement", "tardive")                                   # lecture seule
    assert ActionNIST.query.filter_by(description="tardive").count() == 0


def test_rapport_et_page_incident(app, connecte):
    l1, mgr = connecte("l1"), connecte("mgr")
    valider_phase(l1, mgr, "detection_analyse")
    r = l1.get("/incidents/1/nist/rapport")
    assert r.status_code == 200 and b"Rapport de r" in r.data and b"incomplet" in r.data
    r = l1.get("/incidents/1")
    assert r.status_code == 200 and b"Plan de r" in r.data


def test_mettre_a_jour_entree_non_numerique_ne_plante_pas(app, connecte):
    mgr = connecte("mgr")
    r = mgr.post("/incidents/1/mettre-a-jour", data={"assignee_id": "abc"})
    assert r.status_code == 302
    r = mgr.post("/incidents/1/escalader", data={"assignee_id": "abc"})
    assert r.status_code == 302


def test_admin_ne_peut_pas_modifier(app, connecte):
    adm = connecte("adm")
    assert adm.post(P, data={"phase": "confinement", "description": "x"}).status_code == 403


def test_page_journaux_affiche_les_evenements(app, connecte):
    """Régression : le macro `pagination` masquait la variable du même nom."""
    from app.models import Evenement
    db.session.add(Evenement(source="ssh", type_evenement="echec_authentification",
                             utilisateur="root", ip_source="10.0.0.9", message="Failed password"))
    db.session.commit()
    r = connecte("l1").get("/logs/")
    assert r.status_code == 200 and b"10.0.0.9" in r.data
