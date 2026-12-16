# Kit de collecte forensique : configuration complète

```
Alerte Defender → Kibana (workflows) --HTTPS 8443--> Connecteur Python --SMB 445--> Partage SMB (WORM)
                  10.204.2.20                        10.204.2.21                    10.204.2.23
```

## Machines

| VM | Rôle | IP du projet | IP du labo |
|---|---|---|---|
| SRSX-TST-ELKEA1 | SIEM Elastic 9.5.5 | 10.204.2.20 | 10.0.0.109 |
| SRSX-TST-ELKST1 | Connecteur Python | 10.204.2.21 | 10.0.0.116 |
| SRSX-TST-SMB1 | Partage SMB | 10.204.2.23 | 10.0.0.117 |
| pc1 | Poste analysé (Elastic Defend + osquery) | - | 10.0.0.111 |

## Fichiers

| Fichier | Où | Rôle |
|---|---|---|
| `1-install-preuves-SMB.sh` | VM SMB | Samba, WORM, journal d'audit, pare-feu |
| `2-install-connecteur-PYTHON.sh` | VM Python | connecteur HTTPS, certificat, service, pare-feu |
| `connecteur-preuves.py` | pour lecture | le code du connecteur, déjà inclus dans le script 2 |
| `3-controle-SMB.sh` | VM SMB | contrôle : services, empreintes, WORM |
| `4-audit-conformite.py` | VM SMB | rapport de conformité d'un incident |
| `5-exporter-ma-config.sh` | chaque VM Linux | copie la config réelle, sans secret |
| `workflows/` | Kibana | un workflow par fichier |

## Installer sur des VM neuves

Faire un snapshot, puis lancer chaque script avec `bash fichier.sh`. Ne pas les coller dans le terminal.

1. VM SMB : `bash 1-install-preuves-SMB.sh`. Choisir les mots de passe Samba.
2. VM Python : `bash 2-install-connecteur-PYTHON.sh`. Donner le mot de passe de `svc-backup-elastic`.
3. Kibana, Gestion de la Suite > Connecteurs > HTTP :

| Champ | Valeur |
|---|---|
| Nom et ID | `connecteur-preuves` |
| URL | `https://10.204.2.21:8443` |
| Authentification | de base, utilisateur `elastic-workflow`, mot de passe de `/etc/connecteur-preuves/http.cred` |
| Autorité de certificat | `/tmp/connecteur-preuves.crt` de la VM Python |
| Vérification | Full |

4. Kibana : créer un workflow par fichier de `workflows/`, en commençant par `test-depot-preuve`.

## Workflows

| Workflow | Lancé par | Rôle |
|---|---|---|
| `Investigation_Automatique_Incident_poc` | la règle qui relaie Defender | Case, recherche SIEM, copie des logs |
| kits `kit-...` | l'investigation | analyse par scénario (non fournis ici : à exporter depuis Kibana) |
| `-test collecte--malware` | `kit-malware-1` | collecte sur le poste |
| `collecte-...` | à la main pour l'instant | collecte des autres scénarios |

## Rangement des preuves

```
prod/MDE-969/
├── 1_identification/<date>_<exécution>/
│   ├── synthese.json
│   ├── logs_siem/
│   └── integrite/{sha256,chain_of_custody}/
└── 2_kit/<scénario>/<poste>/<date>_<exécution>/
    ├── decision.json
    ├── manifeste.json
    ├── 1_lecture/
    ├── 2_fichiers_copies/
    └── integrite/{sha256,chain_of_custody}/
```

Vérifier une exécution, depuis son dossier : `cat integrite/sha256/* | sha256sum -c`

Rouvrir un journal, sur une copie : `cat Security.evtx.zip.* > ~/Security.zip`, mot de passe `elastic`.

## Secrets

Aucun mot de passe n'est dans ce dossier. Ils restent sur les VM, dans `/etc/connecteur-preuves/` (`http.cred`, `smb.cred`, `serveur.key`). Ne pas les copier dans le TFE.

## Limites à assumer

- root sur la VM SMB peut contourner le WORM.
- 500 évènements au plus par source dans l'identification.
- Elastic Workflows et la copie de fichiers demandent une licence Enterprise.
- Le certificat est auto-signé : en production, le faire signer par l'autorité interne.
- Alertes Defender et logs FortiGate du labo simulés.
- Un hash valide prouve que le fichier n'a pas changé depuis le calcul, pas que la collecte était légale.

## Dépannage

| Message | Solution |
|---|---|
| Timeout | `nc -zv -w 5 <IP> <port>` depuis la VM source, puis vérifier UFW |
| `401` | recopier `http.cred` dans le connecteur Kibana |
| `LOGON_FAILURE` | relancer le script 2 avec le bon mot de passe Samba |
| `409` | même nom, contenu différent |
| `400` | lire le message renvoyé |

Journaux : `sudo journalctl -u connecteur-preuves -n 30` (VM Python), `sudo tail -20 /var/log/samba/audit.log` (VM SMB).
