"""Chaque page principale doit répondre 200 (aurait détecté l'erreur 500 de /logs/)."""
import pytest

PAGES = ["/", "/equipements/", "/logs/", "/logs/inhabituelles", "/alertes/", "/incidents/",
         "/incidents/1", "/tickets/", "/pcap/", "/iocs/", "/historique", "/rapports/", "/triage/", "/scenarios/"]


@pytest.mark.parametrize("url", PAGES)
def test_pages_principales(connecte, url):
    r = connecte("mgr").get(url, follow_redirects=True)
    assert r.status_code == 200, url


def test_logs_avec_donnees(app, connecte):
    from app import db
    from app.models import Evenement
    for i in range(120):                      # > 50 : la pagination doit s'afficher
        db.session.add(Evenement(source="ssh", type_evenement="echec_authentification",
                                 utilisateur="root", ip_source="1.2.3.4", message=f"m{i}"))
    db.session.commit()
    r = connecte("l2").get("/logs/?page=2")
    assert r.status_code == 200 and b"page-link" in r.data
