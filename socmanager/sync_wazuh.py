"""Synchronisation en ligne de commande, planifiable avec cron :
   */5 * * * * cd /chemin/socmanager && python sync_wazuh.py 1"""
import sys
from app import create_app
from app.wazuh_sync import synchroniser

app = create_app()
with app.app_context():
    res, err = synchroniser(app.config, heures=int(sys.argv[1]) if len(sys.argv) > 1 else 24)
    print(res, *err, sep="\n")
