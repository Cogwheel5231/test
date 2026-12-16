#!/bin/bash
set -e

# Installation des paquets
sudo apt update
sudo apt install -y python3 smbclient openssl curl ufw

# Synchronisation de l'heure
if [ "$(timedatectl show -p NTP --value)" != yes ]; then
    sudo apt install -y systemd-timesyncd
    sudo timedatectl set-ntp true
fi

# Creation du user connecteur
id connecteur || sudo useradd --system --no-create-home --shell /usr/sbin/nologin connecteur

# Mot de passe Samba
sudo install -d -o root -g connecteur -m 750 /etc/connecteur-preuves
read -rsp "Mot de passe Samba de svc-backup-elastic (Entree = garder l'actuel) : " MDP
echo
if [ -n "$MDP" ]; then
    sudo install -o root -g connecteur -m 640 /dev/null /etc/connecteur-preuves/smb.cred
    sudo tee /etc/connecteur-preuves/smb.cred > /dev/null <<EOF
username = svc-backup-elastic
password = $MDP
EOF
fi
unset MDP
sudo test -s /etc/connecteur-preuves/smb.cred || { echo "Mot de passe Samba manquant"; exit 1; }

# Creation du mot de passe HTTP pour Elastic
if ! sudo test -s /etc/connecteur-preuves/http.cred; then
    sudo install -o root -g connecteur -m 640 /dev/null /etc/connecteur-preuves/http.cred
    openssl rand -hex 24 | sudo tee /etc/connecteur-preuves/http.cred > /dev/null
fi

# Creation du certificat HTTPS
if ! sudo test -f /etc/connecteur-preuves/serveur.crt; then
    sudo openssl req -x509 -newkey rsa:3072 -nodes -days 825 \
        -keyout /etc/connecteur-preuves/serveur.key \
        -out /etc/connecteur-preuves/serveur.crt \
        -subj "/CN=connecteur-preuves" \
        -addext "subjectAltName=IP:10.204.2.21,IP:127.0.0.1"
fi
sudo chown root:connecteur /etc/connecteur-preuves/serveur.key
sudo chmod 640 /etc/connecteur-preuves/serveur.key
sudo chmod 644 /etc/connecteur-preuves/serveur.crt

# Creation du code Python
sudo tee /opt/connecteur-preuves.py > /dev/null <<'EOF'
import base64
import hashlib
import hmac
import json
import re
import ssl
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PARTAGE = "//10.204.2.23/preuves"
CRED = "/etc/connecteur-preuves/smb.cred"
CERT = "/etc/connecteur-preuves/serveur.crt"
CLE = "/etc/connecteur-preuves/serveur.key"
HTTP_USER = "elastic-workflow"
HTTP_PASS = Path("/etc/connecteur-preuves/http.cred").read_text().strip()
ATTENDU = b"Basic " + base64.b64encode(f"{HTTP_USER}:{HTTP_PASS}".encode())
TRANSIT = Path("/var/lib/connecteur-preuves")
TAILLE_MAX = 100 * 1024 * 1024
NOM_VALIDE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*")
verrou = threading.Lock()

if not HTTP_PASS:
    raise SystemExit("mot de passe HTTP vide")


class Refus(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def smb(commande):
    r = subprocess.run(
        ["smbclient", PARTAGE, "-A", CRED, "-c", commande],
        capture_output=True, text=True, timeout=300,
    )
    return r.returncode, r.stdout + r.stderr


def lire(chemin):
    with tempfile.TemporaryDirectory(dir=TRANSIT) as d:
        copie = Path(d) / "copie"
        code, sortie = smb(f"get {chemin} {copie}")
        if code == 0 and copie.exists():
            return copie.read_bytes()
        if "OBJECT_NAME_NOT_FOUND" in sortie or "OBJECT_PATH_NOT_FOUND" in sortie:
            return None
        raise Refus(502, f"lecture SMB impossible : {sortie.strip()}")


def ecrire(chemin, contenu):
    existant = lire(chemin)
    if existant is not None:
        if existant == contenu:
            return
        raise Refus(409, f"{chemin} existe deja avec un autre contenu")
    local = TRANSIT / chemin.replace("/", "__")
    local.write_bytes(contenu)
    code, sortie = smb(f"put {local} {chemin}")
    if code != 0:
        raise Refus(502, f"depot SMB impossible : {sortie.strip()}")
    if lire(chemin) != contenu:
        raise Refus(502, f"{chemin} : la copie SMB est differente")
    local.unlink()


def deposer(demande):
    if not isinstance(demande, dict):
        raise Refus(400, "objet JSON attendu")
    for champ in ("case_id", "dossier", "nom", "workflow", "commande"):
        if not isinstance(demande.get(champ), str) or not demande[champ]:
            raise Refus(400, f"champ manquant : {champ}")

    morceaux = ["prod", demande["case_id"], *demande["dossier"].split("/")]
    for m in [*morceaux, demande["nom"]]:
        if not NOM_VALIDE.fullmatch(m):
            raise Refus(400, f"nom refuse : {m!r}")

    if "contenu_base64" in demande:
        try:
            contenu = base64.b64decode(demande["contenu_base64"], validate=True)
        except (ValueError, TypeError):
            raise Refus(400, "contenu_base64 invalide") from None
    elif isinstance(demande.get("contenu"), str):
        contenu = demande["contenu"].encode()
    elif demande.get("contenu") is not None:
        contenu = json.dumps(demande["contenu"], ensure_ascii=False, indent=2).encode()
    else:
        raise Refus(400, "champ manquant : contenu")
    if not contenu:
        raise Refus(400, "contenu vide")

    empreinte = hashlib.sha256(contenu).hexdigest()
    chemin = "/".join([*morceaux, demande["nom"]])
    annexe, fiche, nom_annexe = chemin, chemin, demande["nom"]
    dossiers = ["/".join(morceaux[:i]) for i in range(2, len(morceaux) + 1)]
    racine = demande.get("racine")
    if racine:
        base = f"prod/{demande['case_id']}/{racine}/"
        if not chemin.startswith(base):
            raise Refus(400, "racine invalide")
        annexe = f"{base}integrite/sha256/{demande['nom']}"
        fiche = f"{base}integrite/chain_of_custody/{demande['nom']}"
        nom_annexe = chemin[len(base):]
        dossiers += [f"{base}integrite", f"{base}integrite/sha256", f"{base}integrite/chain_of_custody"]
    smb("; ".join(f"mkdir {d}" for d in dossiers))

    ecrire(chemin, contenu)
    ecrire(f"{annexe}.sha256", f"{empreinte}  {nom_annexe}\n".encode())
    if lire(f"{fiche}.custody.json") is None:
        custody = {
            "case_id": demande["case_id"],
            "collection": {
                "method": "automated",
                "tool": "Elastic Workflow",
                "workflow_id": demande["workflow"],
                "workflow_version": demande.get("version"),
                "query": demande.get("requete"),
                "execution_id": demande.get("execution_id"),
                "command": demande["commande"],
                "collected_by": "svc-backup-elastic",
                "deposited_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            "evidence": {
                "path": chemin,
                "size": len(contenu),
                "sha256": empreinte,
                "verified_on_smb": True,
            },
        }
        ecrire(f"{fiche}.custody.json", json.dumps(custody, ensure_ascii=False, indent=2).encode())
    return {"statut": "ok", "chemin": chemin, "sha256": empreinte, "taille": len(contenu)}


class Connecteur(BaseHTTPRequestHandler):
    timeout = 60

    def repondre(self, code, corps):
        donnees = json.dumps(corps, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(donnees)))
        if code == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="connecteur-preuves"')
        self.end_headers()
        self.wfile.write(donnees)

    def autorise(self):
        recu = (self.headers.get("Authorization") or "").encode("utf-8", "replace")
        if hmac.compare_digest(recu, ATTENDU):
            return True
        print(f"REFUS 401 depuis {self.client_address[0]}", flush=True)
        self.close_connection = True
        self.repondre(401, {"statut": "erreur", "message": "authentification requise"})
        return False

    def do_GET(self):
        if not self.autorise():
            return
        code, sortie = smb("ls prod")
        if code == 0:
            self.repondre(200, {"statut": "ok"})
        else:
            self.repondre(502, {"statut": "erreur", "message": sortie.strip()})

    def do_POST(self):
        if not self.autorise():
            return
        try:
            taille = int(self.headers.get("Content-Length") or 0)
            if not 0 < taille <= TAILLE_MAX:
                self.close_connection = True
                raise Refus(413, "corps vide ou trop gros")
            try:
                demande = json.loads(self.rfile.read(taille))
            except ValueError:
                raise Refus(400, "JSON invalide") from None
            with verrou:
                resultat = deposer(demande)
            print(f"DEPOT {resultat['chemin']} sha256={resultat['sha256']}", flush=True)
            self.repondre(200, resultat)
        except Refus as e:
            print(f"REFUS {e.code} {e}", flush=True)
            self.repondre(e.code, {"statut": "erreur", "message": str(e)})
        except Exception as e:
            print(f"ERREUR {e!r}", flush=True)
            self.repondre(500, {"statut": "erreur", "message": "erreur interne, voir journalctl"})


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version = ssl.TLSVersion.TLSv1_2
tls.load_cert_chain(CERT, CLE)
serveur = ThreadingHTTPServer(("0.0.0.0", 8443), Connecteur)
serveur.socket = tls.wrap_socket(serveur.socket, server_side=True, do_handshake_on_connect=False)
serveur.serve_forever()
EOF

# Creation du service Python
sudo tee /etc/systemd/system/connecteur-preuves.service > /dev/null <<'EOF'
[Unit]
Description=Connecteur de preuves HTTPS vers SMB
After=network-online.target
Wants=network-online.target

[Service]
User=connecteur
ExecStart=/usr/bin/python3 /opt/connecteur-preuves.py
StateDirectory=connecteur-preuves
StateDirectoryMode=0700
UMask=0077
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

# Demarrage du service
sudo systemctl daemon-reload
sudo systemctl enable connecteur-preuves
sudo systemctl restart connecteur-preuves

# Configuration du pare-feu
sudo ufw default deny incoming
sudo ufw allow 22/tcp
sudo ufw allow from 10.204.2.20 to any port 8443 proto tcp
sudo ufw --force enable
sudo ufw status verbose

# Test du connecteur
sudo install -m 644 /etc/connecteur-preuves/serveur.crt /tmp/connecteur-preuves.crt
sleep 2
printf 'user = "elastic-workflow:%s"\n' "$(sudo cat /etc/connecteur-preuves/http.cred)" |
    curl -sS --fail-with-body -K - --cacert /tmp/connecteur-preuves.crt https://127.0.0.1:8443/
echo
echo "OK : connecteur pret"
