import os

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "changez-moi-en-production")
    # PostgreSQL en production, ex: postgresql+psycopg2://soc:soc@db:5432/socmanager
    # SQLite par défaut pour le développement rapide
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///socmanager.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"  # 1 derrière HTTPS
    LOGIN_MAX_ATTEMPTS = int(os.environ.get("LOGIN_MAX_ATTEMPTS", "5"))
    LOGIN_WINDOW_SECONDS = int(os.environ.get("LOGIN_WINDOW_SECONDS", "600"))
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 Mo max par upload
    ALLOWED_EXTENSIONS = {
        "pcap", "pcapng", "log", "txt", "pdf",
        "png", "jpg", "jpeg", "json", "csv", "zip"
    }

    # --- Connexion réelle à Wazuh (laisser vide pour rester en mode import de fichiers)
    # API Wazuh (agents) : https://<serveur>:55000
    WAZUH_API_URL = os.environ.get("WAZUH_API_URL", "")
    WAZUH_API_USER = os.environ.get("WAZUH_API_USER", "wazuh")
    WAZUH_API_PASSWORD = os.environ.get("WAZUH_API_PASSWORD", "")
    # Indexeur Wazuh (alertes, compatible OpenSearch) : https://<serveur>:9200
    WAZUH_INDEXER_URL = os.environ.get("WAZUH_INDEXER_URL", "")
    WAZUH_INDEXER_USER = os.environ.get("WAZUH_INDEXER_USER", "admin")
    WAZUH_INDEXER_PASSWORD = os.environ.get("WAZUH_INDEXER_PASSWORD", "")
    # Certificats auto-signés par défaut en laboratoire : mettre 1 pour vérifier le TLS
    WAZUH_VERIFY_TLS = os.environ.get("WAZUH_VERIFY_TLS", "0") == "1"
    WAZUH_ALERT_MIN_LEVEL = int(os.environ.get("WAZUH_ALERT_MIN_LEVEL", "3"))

    # --- Threat Intelligence MISP (laisser vide = mode démonstration hors-ligne, samples/misp_events.json)
    MISP_URL = os.environ.get("MISP_URL", "")
    MISP_KEY = os.environ.get("MISP_KEY", "")
    MISP_VERIFY_TLS = os.environ.get("MISP_VERIFY_TLS", "0") == "1"
