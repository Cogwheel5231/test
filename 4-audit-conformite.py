#!/usr/bin/env python3
"""Audit de conformite d'un incident, en lecture seule, a lancer sur la VM SMB.

sudo python3 4-audit-conformite.py MDE-969 > rapport-MDE-969.md
"""
import hashlib
import json
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

PROD = Path("/srv/preuves/prod")
AUDIT = Path("/var/log/samba/audit.log")
OK, KO, NV = "CONFORME", "NON CONFORME", "NON VERIFIE"


def charger(chemin):
    try:
        return json.loads(chemin.read_text())
    except (OSError, ValueError):
        return None


def bilan(total, mauvais, texte):
    if total == 0:
        return NV, "aucune preuve a controler"
    if mauvais:
        exemples = ", ".join(f"`{m}`" for m in mauvais[:3])
        return KO, f"{len(mauvais)} sur {total} : {texte}. Exemples : {exemples}"
    return OK, f"{total} sur {total} verifiees"


if len(sys.argv) != 2 or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", sys.argv[1]):
    sys.exit("Usage : sudo python3 4-audit-conformite.py MDE-969")
racine = PROD / sys.argv[1]
if not racine.is_dir():
    sys.exit(f"Dossier introuvable ou droits insuffisants : {racine}")

preuves = sorted(
    p for p in racine.rglob("*")
    if p.is_file() and not p.name.endswith((".sha256", ".custody.json"))
)


def annexes(p):
    """Le .sha256 et le .custody.json : dans integrite/ (nouveau rangement) ou a cote de la preuve."""
    for d in p.parents:
        for s, c in (("integrite/sha256", "integrite/chain_of_custody"), ("integrite", "integrite")):
            sha = d / s / f"{p.name}.sha256"
            if sha.is_file():
                return sha, d / c / f"{p.name}.custody.json"
        if d == racine:
            break
    return Path(f"{p}.sha256"), Path(f"{p}.custody.json")


m = {k: [] for k in ("hash", "date", "horloge", "source", "operateur", "chaine", "version", "erreur", "partiel")}
for p in preuves:
    nom = str(p.relative_to(racine))
    taille = p.stat().st_size
    with p.open("rb") as flux:
        empreinte = hashlib.file_digest(flux, "sha256").hexdigest()

    fichier, fiche = annexes(p)
    if not fichier.is_file() or fichier.read_text().split()[:1] != [empreinte]:
        m["hash"].append(nom)

    custody = charger(fiche) or {}
    c, e = custody.get("collection", {}), custody.get("evidence", {})
    if not c.get("deposited_at", "").endswith("Z"):
        m["date"].append(nom)
    if c.get("clock_synchronized") is not True:
        m["horloge"].append(nom)
    if not c.get("command") or not (c.get("query") or "synthese" in p.name or "custody" in p.name or "defender" in p.name or p.name.startswith(("decision", "manifeste"))):
        m["source"].append(nom)
    if not c.get("collected_by") or not c.get("execution_id"):
        m["operateur"].append(nom)
    if (e.get("sha256"), e.get("size"), e.get("path")) != (empreinte, taille, str(p.relative_to(PROD.parent))):
        m["chaine"].append(nom)
    if not c.get("workflow_version"):
        m["version"].append(nom)

    if e.get("complete") is False:
        m["partiel"].append(nom)
    donnees = None if p.suffix == ".ndjson" else charger(p)
    if isinstance(donnees, dict) and isinstance(donnees.get("hits"), dict):
        if donnees.get("timed_out") or donnees.get("_shards", {}).get("failed"):
            m["erreur"].append(nom)
        total = donnees["hits"].get("total") or {}
        trouves = total.get("value", 0) if isinstance(total, dict) else total
        if trouves > len(donnees["hits"].get("hits", [])) and "defender" not in p.name:
            m["partiel"].append(nom)

n = len(preuves)
regles = [("FOR-001", "Empreinte SHA-256 presente et valide", "Critique",
           *bilan(n, m["hash"], "empreinte absente ou differente"))]

conf = subprocess.run(["testparm", "-s"], capture_output=True, text=True).stdout
journal = AUDIT.read_text(errors="replace") if AUDIT.is_file() else ""
refus = [x for x in journal.splitlines()
         if "|create_file|fail" in x and "|0x10000|" in x and x.endswith("CONTROLE-WORM/temoin.txt")]
if not re.search(r"vfs objects = .*\bworm\b", conf):
    r = KO, "module WORM absent de la configuration Samba"
elif refus and (PROD / "CONTROLE-WORM/temoin.txt").is_file():
    r = OK, f"suppression refusee le {refus[-1].split()[0]} (journal d'audit). Limite : root peut contourner le WORM"
else:
    r = NV, "WORM configure, mais aucun refus prouve : lancer `3-controle-SMB.sh` deux fois a 6 minutes d'ecart"
regles.append(("FOR-002", "Original protege contre la modification", "Critique", *r))

r = bilan(n, m["date"], "date UTC absente")
if r[0] == OK and m["horloge"]:
    r = NV, f"dates presentes, mais synchronisation NTP non enregistree pour {len(m['horloge'])} preuve(s) sur {n}"
regles.append(("FOR-003", "Horodatage UTC et horloge synchronisee", "Elevee", *r))
regles.append(("FOR-004", "Source et requete de collecte", "Critique", *bilan(n, m["source"], "requete exacte absente")))
regles.append(("FOR-005", "Operateur et execution identifies", "Elevee", *bilan(n, m["operateur"], "operateur ou execution absent")))
regles.append(("FOR-006", "Chain of custody coherente avec le fichier", "Critique",
               *bilan(n, m["chaine"], "custody absent ou different du fichier")))
regles.append(("FOR-007", "Version du workflow", "Moyenne", *bilan(n, m["version"], "version absente")))

if not journal:
    r = KO, "journal d'audit absent ou vide"
elif AUDIT.stat().st_mode & (stat.S_IWGRP | stat.S_IWOTH):
    r = KO, "journal modifiable par un autre compte que son proprietaire"
else:
    r = NV, "journal present et droits corrects, mais copie hors de la VM non controlee"
regles.append(("FOR-008", "Journal d'audit protege", "Critique", *r))
regles.append(("FOR-009", "Aucune erreur de collecte ignoree", "Critique",
               *bilan(n, m["erreur"], "recherche expiree ou en erreur partielle")))
synthese = any(p.name.startswith("synthese") for p in preuves)
regles.append(("FOR-010", "Rapport de collecte present", "Elevee",
               OK if synthese else KO, "synthese presente" if synthese else "aucune synthese"))
regles.append(("FOR-011", "Collecte exhaustive", "Elevee",
               *bilan(n, m["partiel"], "copie limitee, plus d'evenements dans Elastic")))

critiques = [x[0] for x in regles if x[3] == KO and x[2] == "Critique"]
if critiques:
    decision = f"{KO} : regle critique en echec ({', '.join(critiques)})"
elif any(x[3] != OK for x in regles):
    decision = "CONFORME AVEC RESERVES : aucune regle critique en echec, voir les points non conformes ou non verifies"
else:
    decision = OK

print(f"# Audit de conformite : {sys.argv[1]}\n")
print(f"- Date : {datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
print(f"- Preuves controlees : {n}")
print(f"- Decision : **{decision}**\n")
print("| Regle | Controle | Gravite | Resultat | Preuve du controle |\n|---|---|---|---|---|")
for ident, titre, gravite, etat, detail in regles:
    print(f"| {ident} | {titre} | {gravite} | **{etat}** | {detail} |")
print("\n_Controle technique en lecture seule. Il ne garantit ni une certification, ni l'admissibilite juridique des preuves._")
sys.exit(1 if critiques else 0)
