
| Composant          | Dépendance                   | Utilisation                             |
| ------------------ | ---------------------------- | --------------------------------------- |
| SIEM               | Elasticsearch                | Recherche et extraction des événements  |
| Interface SOC      | Kibana / Elastic Security    | Gestion des incidents et investigations |
| Automatisation     | Elastic Workflows            | Exécution des différentes collectes     |
| Licence            | **Enterprise**               |                                         |
| Source d'incidents | Microsoft Defender XDR       | Récupération des alertes et incidents   |
| Connecteur         | Python 3                     | Réception et transfert des preuves      |
|                    |                              |                                         |
| API Python         | Bibliothèque HTTP à préciser | Communication avec les workflows        |
| Service Linux      | systemd                      | Exécution permanente du connecteur      |
|                    |                              |                                         |
| Stockage           | Samba / SMBv3                | Conservation des preuves                |
| Sécurité réseau    | UFW                          | Filtrage des communications             |
| Traçabilité        | rsyslog / Samba full_audit   | Journalisation des opérations           |
| Intégrité          | SHA-256                      | Vérification des fichiers               |
| Permissions        | ACL Linux                    | Gestion des droits d'accès              |
| HEURE              | NTP                          |                                         |
# SIEM ELK: 
## Datastream: 

| Catégorie                               | Source                              | Type d'événement       | Data stream                                         | Utilisation dans l'investigation                                        |
| --------------------------------------- | ----------------------------------- | ---------------------- | --------------------------------------------------- | ----------------------------------------------------------------------- |
| **Réseaux**                             | Cisco ISE                           | Cisco ISE              | data_stream.dataset : "cisco_ise.log"               | Authentification réseau, identification des utilisateurs et équipements |
| Réseaux                                 | Fortigate                           | Fortigate              | data_stream.dataset : "fortinet_fortigate.log"      | Analyse du trafic réseau, connexions et communications suspectes        |
|                                         |                                     |                        |                                                     |                                                                         |
| **Endpoint**                            | Elastic Agent                       | Event API              | data_stream.dataset : "endpoint.events.api"         | Surveillance des appels API                                             |
| Endpoint                                | Elastic Agent                       | Event File             | data_stream.dataset : "endpoint.events.file"        | Création, modification et suppression de fichiers                       |
| Endpoint                                | Elastic Agent                       | Event Library          | data_stream.dataset : "endpoint.events.library"     | Chargement de bibliothèques                                             |
| Endpoint                                | Elastic Agent                       | Event Network          | data_stream.dataset : "endpoint.events.network"     | Connexions réseau des processus                                         |
| Endpoint                                | Elastic Agent                       | Event Process          | data_stream.dataset : "endpoint.events.process"     | Création et exécution de processus                                      |
| Endpoint                                | Elastic Agent                       | Event Registry         | data_stream.dataset : "endpoint.events.registry"    | Modifications du registre Windows                                       |
|                                         |                                     |                        |                                                     |                                                                         |
| **Microsoft 365**                       | Microsoft Defender                  | Defender Alert         | data_stream.dataset :  "m365_defender.alert"        | Alertes de sécurité                                                     |
| Microsoft 365                           | Microsoft Defender                  | Defender Incident      | data_stream.dataset : "m365_defender.incident"      | Incidents de sécurité corrélés                                          |
| Microsoft 365                           | Microsoft Defender                  | Defender Vulnerability | data_stream.dataset : "m365_defender.vulnerability" | Vulnérabilités détectées                                                |
| **Microsoft**                           | WEC Collector                       | Windows Forwarded      | data_stream.dataset : "windows.forwarded"           | Événements Windows centralisés                                          |
|                                         |                                     |                        |                                                     |                                                                         |
| **Système**                             | Elastic Agent                       | Application            | data_stream.dataset : "system.application"          | Journaux applicatifs                                                    |
| Système                                 | Elastic Agent                       | Authentication         | data_stream.dataset : "system.auth"                 | Événements d'authentification                                           |
| Système                                 | Elastic Agent                       | Security               | data_stream.dataset : "system.security"             | Événements de sécurité                                                  |
| Système                                 | Elastic Agent                       | Syslog                 | data_stream.dataset : "system.syslog"               | Journaux système Linux                                                  |
| Système                                 | Elastic Agent                       | System                 | data_stream.dataset : "system.system"               | Événements système Linux et Windows                                     |
| **Elastic**                             | Elastic Agent                       | Endpoint Security      | data_stream.dataset : "elastic_agent"               | Événements de sécurité et détections endpoint                           |
|                                         |                                     |                        |                                                     |                                                                         |
| Entra                                   | Microsoft Entra ID Entity Analytics | Microsoft Entra User   | entityanalytics_entra_id.entity                     |                                                                         |
| Entra                                   | Microsoft Entra ID Entity Analytics | Microsoft Entra device | entityanalytics_entra_id.device                     |                                                                         |
|                                         |                                     |                        |                                                     |                                                                         |
|                                         |                                     |                        |                                                     |                                                                         |
| limitation:                             | actuelle                            |                        |                                                     |                                                                         |
| Microsoft Entra ID                      |                                     |                        |                                                     |                                                                         |
| Microsoft Exchange Online Message Trace |                                     |                        |                                                     |                                                                         |
## Workflow : 

### Investigation_Automatique_Incident
```
Lecture alerte 
Lecture donné dans le siem 
par datastream 

Créer un case 
Add commentaire 
shynthèse 
enrichisement 
ajoutes les élément de preuves 
ajoutes le tag de scénario
lance scénario

recuperation de la commande qui fait la collecte pour chain of custody 

envoi des logs trigers par l'alert (IOC) et du sha256
sur le stockage 
```
## Kit :
### kit-compromission-compte
```
Event hub (pas dispo)
Microsoft Entra ID Entity Analytics

recuperation de la commande qui fait la collecte pour chain of custody 
envoi des preuves par l'alert (IOC) et du sha256
sur le stockage 
```
### kit-malware-1
```
get process 
get command history 
get historique, extension , télechargement
get evtx
get port open endpoint (ss -tulpn)

recuperation de la commande qui fait la collecte pour chain of custody 
envoi des preuves par l'alert (IOC) et du sha256
sur le stockage 
```
### kit-exfiltration
```
get process 
get 
get port open 

recuperation de la commande qui fait la collecte pour chain of custody 
envoi des preuves par l'alert (IOC) et du sha256
sur le stockage 
```
### kit-exploitation-vuln
```
get process 
get command history 
get historique, extension , télechargement
get evtx


recuperation de la commande qui fait la collecte pour chain of custody 
envoi des preuves par l'alert (IOC) et du sha256
sur le stockage 
```
### kit-phishing
```
get user login
get historique 
get groupe entra 
get commande history 

recuperation de la commande qui fait la collecte pour chain of custody 
envoi des preuves par l'alert (IOC) et du sha256
sur le stockage 
```

# VM Python
## Python 3

Rôle : 
- Réception des fichiers provenant des workflows Elastic.
Dépendances :
- Python 3
- Bibliothèque HTTP utilisée par le connecteur
- Accès réseau au serveur SMB
- Service systemd
Communication :

| sortie | TCP 8080    |
| ------ | ----------- |
| entré  | TCP 445     |
| IP     | 10.204.2.21 |

# VM SMB
## SMB
Rôle : 
- Réception des fichiers provenant du python
Dépendances :
- smb v3 
- config worm 
- user soc(alexi,bruno)
- user service
- acl 
- dossier preuve
Communication :

| sortie | TCP 445     |
| ------ | ----------- |
| entré  | TCP 445     |
| IP     | 10.204.2.22 |

ip :
SRSX-TST-ELKEA1
siem 
10.204.2.20
 
SRSX-TST-ELKST1
linux onboardé 
python
10.204.2.21
 
SRSX-TST-ELKWI1
windows onboardé 
10.204.2.22
 
SRSX-TST-SMB1
smb
10.204.2.23
