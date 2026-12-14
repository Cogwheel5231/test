## 1. Ton architecture de collecte

Je la structurerais ainsi :

| Étape                             | Fonctionnement                                                     | Conservation                    |
| --------------------------------- | ------------------------------------------------------------------ | ------------------------------- |
| **1. Identification SOC**         | Recherche dans les data streams du SIEM                            | Résultats d'identification      |
| **2. Création du dossier SMB**    | Création après le socle d'identification                           | Répertoire associé à l'incident |
| **3. Kits d'investigation**       | Recherches ciblées par utilisateur, hostname, IOC, etc.            | JSON et SHA-256 par collecte    |
| **4. Collecte volatile**          | Collecte légère si les indicateurs justifient un approfondissement | Artefacts endpoint              |
| **5. Collecte forensic complète** | Après validation de l'analyste                                     | EVTX, registre, artefacts, etc. |
## 1.1 fonctionnement des workflows
```
              +-------------------------+
              |   Microsoft Defender    |
              |           XDR           |
              |    Alertes / Incidents  |
              +------------+------------+
                           |
                           v
              +-------------------------+
              | WORKFLOW IDENTIFICATION |
              |                         |
              | - Extraction des IOC    |
              | - Recherche SIEM        |
              | - Correlation           |
              | - Synthese SOC          |
              +------------+------------+
                           |
                +----------+----------+
                |                     |
                v                     v
       +----------------+    +--------------------+
       | ELASTIC SIEM   |    | STOCKAGE SMB       |
       |                |    |                    |
       | - Endpoint     |    | CASE-001/          |
       | - Firewall     |    |  identification/   |
       | - Cisco ISE    |    |   JSON + SHA256    |
       | - Serveurs     |    |   par data stream  |
       +----------------+    +--------------------+
                |
                v
       +---------------------------+
       | TAG TYPE D'INCIDENT       |
       |                           |
       | Malware / Phishing /      |
       | Compte / Exfiltration /   |
       | Exploitation CVE          |
       +-------------+-------------+
                     |
                     v
       +---------------------------+
       | WORKFLOW KIT-(INCIDENT)   |
       |                           |
       | - Recherche SIEM ciblee   |
       | - Analyse IOC             |
       | - Collecte volatile       |
       |   legere si justifiee     |
       +-------------+-------------+
                     |
                     v
       +---------------------------+
       | STOCKAGE SMB              |
       |                           |
       | CASE-001/kits/            |
       | - Resultats JSON          |
       | - Artefacts volatils      |
       | - SHA256                  |
       +-------------+-------------+
                     |
                     v
       +---------------------------+
       | QUALIFICATION SOC         |
       |                           |
       | Incident True Positive ?  |
       +-------------+-------------+
                     |
             +-------+-------+
             |               |
            NON             OUI
             |               |
             v               v
       +-----------+  +----------------------+
       | Cloture / |  | NOTIFICATION TEAMS   |
       | Suivi     |  |                      |
       +-----------+  | - Lien vers le SIEM  |
                      | - Demande de collecte|
                      +----------+-----------+
                                 |
                                 v
                      +----------------------+
                      | VALIDATION HUMAINE   |
                      |                      |
                      | Collecte autorisee ? |
                      +----------+-----------+
                                 |
                         +-------+-------+
                         |               |
                        NON             OUI
                         |               |
                         v               v
                    +---------+  +--------------------+
                    | Fin /   |  | WORKFLOW FORENSIC  |
                    | Suivi   |  |                    |
                    +---------+  | - EVTX             |
                                 | - Registre         |
                                 | - Historique       |
                                 | - Prefetch         |
                                 | - Autres artefacts |
                                 +---------+----------+
                                           |
                                           v
                                 +--------------------+
                                 | STOCKAGE SMB       |
                                 |                    |
                                 | CASE-001/endpoint/ |
                                 | - Artefacts        |
                                 | - SHA256           |
                                 +---------+----------+
                                           |
                                           v
                                 +--------------------+
                                 | CHAIN OF CUSTODY   |
                                 |                    |
                                 | - Manifest global  |
                                 | - Provenance       |
                                 | - Horodatage       |
                                 | - Workflow utilise |
                                 | - SHA256           |
                                 | - Historique       |
                                 +--------------------+
```

---

## 2. coupure avoir un json par datastream  ainsi qu'un sha256

- `collection_start` : début de la collecte.
- `collection_end` : fin de la collecte.
- `@timestamp` : période des événements recherchés.
- `event.ingested` : moment d'ingestion, lorsqu'il est disponible.

---

## 3. Organisation des preuves par kit
```
CASE-001/
│
├── identification/
│ ├── inc-identification-01.json
│ └── identification-01.sha256
│ ├── inc-m365_defender.incident-01.json
│ └── inc-m365_defender.incident-01.sha256
│ ├── inc-windows.forwarded-01.json
│ └── inc-windows.forwarded-01.sha256
│ ├── inc-cisco_ise-01.json
│ └── inc-cisco_ise-01.sha256
│ ├── inc-fortigate-01.json
│ └── inc-fortigate-01.sha256
│
├── kits/
│ ├── malware/
│ │ ├── host-WIN001/
│ │ │ ├── ev-processes-01.json
│ │ │ ├── ev-processes-01.sha256
│ │ │ ├── ev-network-01.json
│ │ │ └── ev-network-01.sha256
│ │ │
│ │ └── user
│ │ │ └── jdupont/
│ │ │ │└── ev-authentication-01.json
│ │ │ │└── ev-authentication-01.sha256
│
├── endpoint/
│ ├── host-WIN001/
│ │ │└── file.exe
│ │ │└── file.exe.sha256
|
├── manifest.json
└── custody.json

```


---

## 4. Automatiser la Chain of Custody

```
{
"evidence_id": "ev-001",
"case_id": "CASE-001",
"collection": {
"method": "automated",
"tool": "Elastic Workflow",
"workflow_id": "kit-malware",
"workflow_version": "1.0",
"source": "Elasticsearch",
"collected_by": "svc-forensic-collection",
"collected_at": "2026-12-14T08:30:00Z"
},
"evidence": {
"filename": "processes.json",
"sha256": "<SHA256_DU_FICHIER>"
}
}
```

emplacement de test /srv/preuves
ce qui fait 3 chain of custody différente donc une par workflow lancer 
- La création de la preuve.
- Son emplacement de stockage.
- Les accès et transferts.
- Les vérifications d'intégrité.
- Les éventuels changements de responsabilité.

---
## 5. Depot de preuve 

| Dépôt de preuve: |        |      |      |
| ---------------- | ------ | ---- | ---- |
| SMB              |        |      |      |
| Retention        | WORM   | 1 AN | VLAN |
| Hash             | sha256 | md5  |      |
|                  |        |      |      |

| Utilisateur: |                |                |
| ------------ | -------------- | -------------- |
|              | Compte Service | Equipe Sécu    |
|              | Elastic        | (Bruno, Alexi) |

connecteur temporairement en http actuellement sur le port 8080 

```
              +-------------------------+
              |          SIEM           |
              |                         |
              | - Elastic search 1/2/3  |
              | - Kibana                |
              +------------+------------+
			               |
                           v
              +-------------------------+
              |   Connecteur python     |
              |                         | 
              |      script python      |
              |      port 8080          |     
		      |      http --> smb       |
			  |                         |
	          |     Recois le fichier   |
	          |      calcul du hash     |
	          |      connecte smb       |
              |      depose le fichier  |
              | calcul du hash sur smb  |
              +------------+------------+
                           |
                           v
			    +--------------------+
			    |       SMB          |
			    | SMB: v3  port: 445 |
			    | worm               |
			    |                    |
			    | /srv/preuves/temp  |
			    | /srv/preuves/prod  |
			    |                    |
			    |script:             |
			    |suppression 1an temp|
			    |                    |
			    | compte:            |
			    | write/read/copy    |
			    |   elastic          |
			    |   alexi/bruno      |
			    |                    |
			    | SIEM               |
			    | audit :            |
			    | accès\dépot\lecure |
			    | remove\            |
			    +--------------------+
```

---
## 6. 
l'identification , va mettre un tag qui sont (Compromission de compte, Malware, Exfiltration de donné ,exploitation de vulnérabilité, phishing)

Suite a la réception de tag , le kit en question sera lancer et effectuera la collecte des élément volatile ,et ensuite   Demande validation collecte forensique poussé  




