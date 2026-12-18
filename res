# =====================================================================
# KIT FORENSIC - SCÉNARIO MALWARE (ANSSI santé)
# Stack 9.5.x : inputs sous le trigger manual.
# Appelé par Investigation_Automatique_Incident (workflow.execute) ou lancé à la main.
# LECTURE SEULE : aucune action ne modifie le poste. osquery = SELECT uniquement.
#
# Questions d'investigation :
#   Q1. Le fichier détecté s'est-il exécuté sur le poste ? (4688)
#   Q2. A-t-il installé une persistance ? (services 7045/4697, tâches 4698)
#   Q3. Le poste a-t-il contacté l'URL / le domaine de téléchargement, et vers où sortait-il ? (FortiGate)
#   Q4. La même empreinte existe-t-elle ailleurs dans le parc ? (alertes Defender)
#   Q5. (option) État actuel du poste : processus, connexions, persistance, extensions navigateur,
#       fichiers à extension suspecte dans Téléchargements/Temp (osquery live)
#   Q6. Comment l'utilisateur est-il arrivé sur le lien ? (domaines visités juste avant le téléchargement)
#   Q7. Depuis quand le domaine malveillant est-il contacté dans le parc ? (30 j, tous postes)
#   Q8. D'autres fichiers à extension à risque ont-ils été lancés depuis Téléchargements/Temp ? (4688)
# =====================================================================
name: kit--malware
description: "Kit forensic - malware : exécution, persistance, réseau, propagation de l'empreinte. Lecture seule, consignation dans le Case."
enabled: true
tags: [forensic, kit, malware]
version: "1"

triggers:
  - type: manual
    inputs:
      - name: case_id
        type: string
        required: true
        description: "ID du Case où tout est consigné"
      - name: alert_id
        type: string
        required: true
        description: "m365_defender.incident.alert.id de l'alerte Defender à investiguer"

consts:
  collecte_demande: true       # false = le kit ne demande plus la collecte ; rien ne part jamais sans l'accord d'un humain
  postes_exclus: "siem-dc"     # séparés par des virgules : aucune demande pour ces machines
  defender_incident: "logs-m365_defender.incident-*"
  index_endpoint: "logs-system.security-*"
  index_system: "logs-system.system-*"
  index_serveur: "logs-windows.forwarded-*"     # journaux transférés (WEF)
  index_forti: "logs-fortinet_fortigate.log-*"
  index_dns: "logs-endpoint.events.network-*,logs-windows.sysmon_operational-*"     # noms demandés au DNS, avec le programme
  index_registre: "logs-endpoint.events.registry-*,logs-windows.sysmon_operational-*"
  index_powershell: "logs-windows.powershell_operational-*"
  marge: "24h"                 # fenêtre = activité de l'alerte +/- marge
  propagation: "720h"          # recherche de l'empreinte et du domaine sur 30 jours
  avant_dl: "2h"               # navigation reconstituée avant le début de l'activité
  osquery_actif: false         # true = lance les requêtes osquery live sur le poste (lecture seule)
  collecteur: elastic_defend       # elastic_defend (labo) | defender_elastic | defender_portail (CHRSM)
  recepteur_url: "http://10.0.0.112:8080"     # récepteur de preuves : copie locale verrouillée + copie SMB (WORM)

outputs:
  - name: resume
    type: string
  - name: niveau
    type: string
  - name: decision
    type: string
  - name: machine
    type: string

settings:
  timeout: 15m

steps:
  # -------------------------------------------------------------------
  # 1. Relire l'alerte Defender : source unique des pivots
  # -------------------------------------------------------------------
  - name: lire_alerte
    type: elasticsearch.search
    with:
      index: "{{ consts.defender_incident }}"
      size: 1
      sort:
        - "@timestamp": { order: desc }
      query:
        bool:
          filter:
            - term: { m365_defender.incident.alert.id: "{{ inputs.alert_id }}" }

  - name: alerte_introuvable
    type: workflow.fail
    if: "steps.lire_alerte.output.hits.total.value : 0"
    with:
      message: "Alerte Defender {{ inputs.alert_id }} introuvable dans {{ consts.defender_incident }}"
      reason: alerte_introuvable

  # -------------------------------------------------------------------
  # 2. Pivots extraits UNE fois (les collectes n'utilisent que variables.*)
  #    evidence : snake_case (intégration Elastic) OU camelCase (alertes simulées) -> on lit les deux
  # -------------------------------------------------------------------
  # -------------------------------------------------------------------
  # Verdict de socle (même règle que le workflow d'investigation) : reel / a_verifier / faux_positif_probable.
  # Une collecte n'est proposée que si le verdict n'est pas « faux positif probable ».
  # -------------------------------------------------------------------
  - name: verdict_socle_calcul
    type: data.set
    with:
      verdict_socle: >-
        {% assign incident = steps.lire_alerte.output.hits.hits[0]._source.m365_defender.incident %}{% assign classement = incident.classification | default: 'unknown' %}{% assign severite = incident.severity | default: 'unknown' | downcase %}{% if classement == 'truePositive' %}reel{% elsif classement == 'falsePositive' %}faux_positif_probable{% elsif incident.status == 'resolved' and severite == 'low' %}faux_positif_probable{% else %}a_verifier{% endif %}

  - name: pivots
    type: data.set
    with:
      hote: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}
        {%- assign machine = alerte_src.host.name | join: '<|>' | split: '<|>' | first -%}
        {%- if machine == blank -%}{%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- assign machine = element.device_dns_name | default: element.deviceDnsName | default: element.host_name | default: element.hostName -%}{%- if machine != blank -%}{%- break -%}{%- endif -%}{%- endfor -%}{%- endif -%}
        {{- machine | downcase -}}
      compte: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}{%- assign candidat = "" -%}
        {%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- assign compte = element.user_account.account_name | default: element.userAccount.accountName -%}{%- if compte != blank and candidat == "" -%}{%- assign candidat = compte -%}{%- endif -%}{%- endfor -%}
        {%- if candidat == "" -%}{%- for compte_vu in alerte_src.related.user -%}{%- unless compte_vu contains "@" or compte_vu contains " " or compte_vu contains "S-1-5-" -%}{%- assign candidat = compte_vu -%}{%- break -%}{%- endunless -%}{%- endfor -%}{%- endif -%}
        {{- candidat | downcase -}}
      upn: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}{%- assign candidat = "" -%}
        {%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- assign upn = element.user_account.user_principal_name | default: element.userAccount.userPrincipalName -%}{%- if upn != blank and candidat == "" -%}{%- assign candidat = upn -%}{%- endif -%}{%- endfor -%}
        {%- if candidat == "" -%}{%- for compte_vu in alerte_src.related.user -%}{%- if compte_vu contains "@" -%}{%- assign candidat = compte_vu -%}{%- break -%}{%- endif -%}{%- endfor -%}{%- endif -%}
        {{- candidat | downcase -}}
      ip: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}{%- assign indice = "" -%}
        {%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- assign ip = element.last_ip_address | default: element.lastIpAddress -%}{%- if ip != blank and indice == "" -%}{%- assign indice = ip -%}{%- endif -%}{%- endfor -%}
        {%- if indice == "" -%}{%- for element_ip in alerte_src.host.ip -%}{%- unless element_ip == "127.0.0.1" or element_ip == "::1" -%}{%- assign indice = element_ip -%}{%- break -%}{%- endunless -%}{%- endfor -%}{%- endif -%}
        {{- indice -}}
      sha256: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}
        {%- assign valeur = alerte_src.file.hash.sha256 | join: '<|>' | split: '<|>' | first -%}
        {%- if valeur == blank -%}{%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- assign valeur = element.file_details.sha256 | default: element.fileDetails.sha256 -%}{%- if valeur != blank -%}{%- break -%}{%- endif -%}{%- endfor -%}{%- endif -%}
        {{- valeur | downcase -}}
      fichier_nom: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}
        {%- assign valeur = alerte_src.file.name | join: '<|>' | split: '<|>' | first -%}
        {%- if valeur == blank -%}{%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- assign valeur = element.file_details.file_name | default: element.fileDetails.fileName -%}{%- if valeur != blank -%}{%- break -%}{%- endif -%}{%- endfor -%}{%- endif -%}
        {{- valeur -}}
      fichier_chemin: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}
        {{- alerte_src.file.path | join: '<|>' | split: '<|>' | first -}}
      url: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}
        {%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- if element.url != blank -%}{{- element.url -}}{%- break -%}{%- endif -%}{%- endfor -%}
      # adresse publique citée par l'alerte (serveur C2), jamais celle de la machine
      ip_alerte: >-
        {%- assign alerte_src = steps.lire_alerte.output.hits.hits[0]._source -%}{%- assign valeur = alerte_src.source.ip | join: '<|>' | split: '<|>' | first -%}{%- if valeur == blank -%}{%- for element in alerte_src.m365_defender.incident.alert.evidence -%}{%- if element.ip_address != blank -%}{%- assign valeur = element.ip_address -%}{%- break -%}{%- endif -%}{%- endfor -%}{%- endif -%}{{- valeur -}}
      titre: "{{ steps.lire_alerte.output.hits.hits[0]._source.m365_defender.incident.alert.title }}"
      debut: >-
        {%- assign alerte = steps.lire_alerte.output.hits.hits[0]._source.m365_defender.incident.alert -%}
        {{- alerte.first_activity_datetime | default: alerte.firstActivityDateTime | default: steps.lire_alerte.output.hits.hits[0]._source['@timestamp'] -}}
      fin: >-
        {%- assign alerte = steps.lire_alerte.output.hits.hits[0]._source.m365_defender.incident.alert -%}
        {{- alerte.last_activity_datetime | default: alerte.lastActivityDateTime | default: steps.lire_alerte.output.hits.hits[0]._source['@timestamp'] -}}

  - name: pivots_derives
    type: data.set
    with:
      hote_court: "{{ variables.hote | split: '.' | first }}"
      domaine: >-
        {%- assign morceaux_url = variables.url | split: "/" -%}{{- morceaux_url[2] | split: ":" | first | downcase -}}
      chemin_sql: "{{ variables.fichier_chemin | replace: \"'\", \"''\" }}"   # échappement SQL osquery
      a_hote: "{% if variables.hote != blank %}oui{% else %}non{% endif %}"
      a_ip: "{% if variables.ip != blank %}oui{% else %}non{% endif %}"
      a_hash: "{% if variables.sha256 != blank %}oui{% else %}non{% endif %}"
      a_fichier: "{% if variables.fichier_nom != blank %}oui{% else %}non{% endif %}"
      a_url: "{% if variables.url != blank %}oui{% else %}non{% endif %}"
      a_compte: "{% if variables.compte != blank %}oui{% else %}non{% endif %}"
      a_domaine: "{% if variables.url != blank and variables.url contains '/' %}oui{% else %}non{% endif %}"

  # -------------------------------------------------------------------
  # Q0. Le poste envoie-t-il ses journaux de processus (4688) ? Sinon Q1 et Q8 ne prouvent rien.
  # -------------------------------------------------------------------
  - name: q0_journaux
    type: elasticsearch.request
    if: "variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_endpoint }},{{ consts.index_serveur }}/_search"
      body:
        track_total_hits: true
        size: 0
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - term: { event.code: "4688" }
            should:
              - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
              - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
            minimum_should_match: 1

  # -------------------------------------------------------------------
  # Q1. Exécution : création de processus du binaire (4688) sur le poste
  #     Prérequis : audit "Création de processus" + ligne de commande activés par GPO
  # -------------------------------------------------------------------
  - name: q1_execution
    type: elasticsearch.request
    if: "variables.a_hote : oui and variables.a_fichier : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_endpoint }},{{ consts.index_serveur }}/_search"
      body:
        track_total_hits: true
        size: 10
        sort:
          - "@timestamp": { order: asc }
        _source: ["@timestamp", "host.name", "user.name", "process.executable", "process.command_line", "process.pid", "process.parent.executable"]
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - term: { event.code: "4688" }
              - wildcard: { process.executable: { value: "*{{ variables.fichier_nom }}", case_insensitive: true } }
            should:
              - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
              - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
            minimum_should_match: 1

  # -------------------------------------------------------------------
  # Q2. Persistance : service installé (7045 System / 4697 Security), tâche planifiée (4698)
  # -------------------------------------------------------------------
  - name: q2_persistance
    type: elasticsearch.request
    if: "variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_endpoint }},{{ consts.index_system }},{{ consts.index_serveur }}/_search"
      body:
        track_total_hits: true
        size: 100
        sort:
          - "@timestamp": { order: asc }
        _source: ["@timestamp", "event.code", "host.name", "user.name", "winlog.event_data.ServiceName", "winlog.event_data.ImagePath", "winlog.event_data.ServiceFileName", "winlog.event_data.TaskName", "winlog.event_data.TaskContent", "service.name"]
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - terms: { event.code: ["7045", "4697", "4698"] }
            should:
              - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
              - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
            minimum_should_match: 1
        aggs:
          # ce qui est installé APRÈS le début de l'activité ; l'emplacement du programme décide ensuite de la gravité
          apres: { filter: { range: { "@timestamp": { gte: "{{ variables.debut }}" } } } }

  # Un service ou une tâche qui lance un programme depuis un dossier utilisateur ou temporaire est inhabituel :
  # c'est ce critère, et non le simple nombre d'installations, qui rend la persistance critique.
  - name: persistance_inhabituelle
    type: data.set
    with:
      # un même service laisse deux évènements (4697 et 7045) : on compte les noms, pas les évènements
      noms_inhabituels: >-
        {%- assign vus = '¦' -%}{%- for doc in steps.q2_persistance.output.hits.hits -%}{% assign donnees_evt = doc._source.winlog.event_data %}{% assign commande = donnees_evt.ImagePath | default: donnees_evt.ServiceFileName %}{% if commande == blank and donnees_evt.TaskContent != blank %}{% assign commande = donnees_evt.TaskContent | split: '<Command>' | slice: 1, 1 | join: '' | split: '</Command>' | first %}{% endif %}{% assign en_minuscules = commande | downcase %}{% assign anomalie = false %}{% if en_minuscules contains '\\users\\' or en_minuscules contains '\\temp\\' or en_minuscules contains 'powershell' or en_minuscules contains '%comspec%' or en_minuscules contains 'cmd /c' or en_minuscules contains 'cmd.exe /c' or en_minuscules contains ' -enc' %}{% assign anomalie = true %}{% elsif en_minuscules contains '\\programdata\\' %}{% unless en_minuscules contains '\\programdata\\microsoft\\windows defender' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% assign nom = donnees_evt.ServiceName | default: donnees_evt.TaskName | default: '-' %}{% assign cle = '¦' | append: nom | append: ' ' | append: commande | append: '¦' %}{% assign inhabituel = anomalie %}{%- assign minutes = '¦' | append: nom | append: '¦' -%}{%- if inhabituel -%}{%- unless vus contains minutes -%}{%- assign vus = vus | append: nom | append: '¦' -%}{%- endunless -%}{%- endif -%}{%- endfor -%}{{- vus -}}
      nb_inhabituel: >-
        {%- assign vus = '¦' -%}{%- assign nombre = 0 -%}{%- for doc in steps.q2_persistance.output.hits.hits -%}{% assign donnees_evt = doc._source.winlog.event_data %}{% assign commande = donnees_evt.ImagePath | default: donnees_evt.ServiceFileName %}{% if commande == blank and donnees_evt.TaskContent != blank %}{% assign commande = donnees_evt.TaskContent | split: '<Command>' | slice: 1, 1 | join: '' | split: '</Command>' | first %}{% endif %}{% assign en_minuscules = commande | downcase %}{% assign anomalie = false %}{% if en_minuscules contains '\\users\\' or en_minuscules contains '\\temp\\' or en_minuscules contains 'powershell' or en_minuscules contains '%comspec%' or en_minuscules contains 'cmd /c' or en_minuscules contains 'cmd.exe /c' or en_minuscules contains ' -enc' %}{% assign anomalie = true %}{% elsif en_minuscules contains '\\programdata\\' %}{% unless en_minuscules contains '\\programdata\\microsoft\\windows defender' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% assign nom = donnees_evt.ServiceName | default: donnees_evt.TaskName | default: '-' %}{% assign cle = '¦' | append: nom | append: ' ' | append: commande | append: '¦' %}{% assign inhabituel = anomalie %}{%- if inhabituel -%}{%- unless vus contains cle -%}{%- assign nombre = nombre | plus: 1 -%}{%- assign vus = vus | append: nom | append: ' ' | append: commande | append: '¦' -%}{%- endunless -%}{%- endif -%}{%- endfor -%}{{- nombre -}}

  # -------------------------------------------------------------------
  # Q3. Réseau : le poste a-t-il joint le domaine de téléchargement ? vers où sortait-il ?
  # -------------------------------------------------------------------
  - name: q3_reseau
    type: elasticsearch.request
    if: "variables.a_ip : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_forti }}/_search"
      body:
        track_total_hits: true
        size: 0
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - term: { source.ip: "{{ variables.ip }}" }
        aggs:
          vers_ip:
            filter: { term: { destination.ip: "{{ variables.ip_alerte | default: '192.0.2.1' }}" } }
            aggs:
              premier: { min: { field: "@timestamp" } }
          vers_domaine:
            filter:
              bool:
                should:
                  - term: { url.domain: "{{ variables.domaine | default: 'aucun-domaine' }}" }
                  - term: { destination.domain: "{{ variables.domaine | default: 'aucun-domaine' }}" }
                minimum_should_match: 1
            aggs:
              premier: { min: { field: "@timestamp" } }
              actions: { terms: { field: event.action, size: 5 } }
          top_destinations: { terms: { field: destination.ip, size: 10 } }
          top_pays: { terms: { field: destination.geo.country_iso_code, size: 10 } }
          top_ports: { terms: { field: destination.port, size: 10 } }
          # après l'alerte, destinations vues 5 fois au plus : l'inhabituel, pas le trafic courant
          avant:
            filter: { range: { "@timestamp": { lt: "{{ variables.debut }}" } } }
            aggs: { ips: { terms: { field: destination.ip, size: 1000 } } }
          apres:
            filter: { range: { "@timestamp": { gte: "{{ variables.debut }}" } } }
            aggs:
              toutes:
                terms: { field: destination.ip, size: 50 }
                aggs:
                  ports: { terms: { field: destination.port, size: 5 } }
                  pays: { terms: { field: destination.geo.country_iso_code, size: 1 } }
                  premier: { min: { field: "@timestamp" } }
              rares:
                rare_terms: { field: destination.ip, max_doc_count: 5 }
                aggs:
                  ports: { terms: { field: destination.port, size: 5 } }
                  pays: { terms: { field: destination.geo.country_iso_code, size: 1 } }
                  actions: { terms: { field: event.action, size: 3 } }
                  premier: { min: { field: "@timestamp" } }

  # -------------------------------------------------------------------
  # Q4. Propagation : la même empreinte dans d'autres alertes Defender (tout le parc, LECTURE d'index)
  # -------------------------------------------------------------------
  - name: q4_propagation
    type: elasticsearch.request
    if: "variables.a_hash : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.defender_incident }}/_search"
      body:
        track_total_hits: true
        size: 0
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "now-{{ consts.propagation }}" } }
              - term: { file.hash.sha256: "{{ variables.sha256 }}" }
        aggs:
          # identifiant Defender de la machine : présent même quand host.name manque
          postes:
            terms: { field: m365_defender.incident.alert.evidence.mde_device_id, size: 20 }
            aggs:
              noms: { terms: { field: host.name, size: 1 } }
          incidents: { cardinality: { field: m365_defender.incident.alert.incident_id } }
          premiere: { min: { field: "@timestamp" } }

  # -------------------------------------------------------------------
  # Q6. Navigation juste avant le téléchargement (domaines seulement, pas d'URL complète :
  #     les chemins peuvent contenir des identifiants de patients)
  # -------------------------------------------------------------------
  - name: q6_navigation
    type: elasticsearch.request
    if: "variables.a_ip : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_forti }}/_search"
      body:
        track_total_hits: true
        size: 25
        sort:
          - "@timestamp": { order: desc }
        _source: ["@timestamp", "url.domain", "event.action", "fortinet.firewall.catdesc"]
        collapse:
          field: url.domain
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.avant_dl }}", lte: "{{ variables.debut }}||+5m" } }
              - term: { source.ip: "{{ variables.ip }}" }
              - exists: { field: url.domain }

  # -------------------------------------------------------------------
  # Q7. Historique du domaine malveillant dans tout le parc (30 j)
  # -------------------------------------------------------------------
  - name: q7_historique_domaine
    type: elasticsearch.request
    if: "variables.a_url : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_forti }}/_search"
      body:
        track_total_hits: true
        size: 0
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "now-{{ consts.propagation }}" } }
            should:
              - term: { url.domain: "{{ variables.domaine }}" }
              - term: { destination.domain: "{{ variables.domaine }}" }
            minimum_should_match: 1
        aggs:
          premier: { min: { field: "@timestamp" } }
          dernier: { max: { field: "@timestamp" } }
          nb_ip: { cardinality: { field: source.ip } }
          ip_internes: { terms: { field: source.ip, size: 15 } }
          actions: { terms: { field: event.action, size: 5 } }

  # -------------------------------------------------------------------
  # Q8. Fichiers à extension à risque lancés depuis Téléchargements / Temp / AppData (4688)
  # -------------------------------------------------------------------
  - name: q8_extensions_risque
    type: elasticsearch.request
    if: "variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_endpoint }},{{ consts.index_serveur }}/_search"
      body:
        track_total_hits: true
        size: 100
        sort:
          - "@timestamp": { order: asc }
        _source: ["@timestamp", "user.name", "process.executable", "process.command_line", "process.parent.executable"]
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - term: { event.code: "4688" }
              - bool:
                  should:
                    - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
                    - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
                  minimum_should_match: 1
              - bool:
                  should:
                    - wildcard: { process.command_line: { value: "*\\\\downloads\\\\*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*\\\\appdata\\\\local\\\\temp\\\\*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*\\\\appdata\\\\roaming\\\\*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*\\\\users\\\\public\\\\*", case_insensitive: true } }
                  minimum_should_match: 1
              - bool:
                  should:
                    - wildcard: { process.command_line: { value: "*.exe*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.scr*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.msi*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.js*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.jse*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.vbs*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.vbe*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.wsf*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.hta*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.ps1*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.bat*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.cmd*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.lnk*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.iso*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.img*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.vhd*", case_insensitive: true } }
                    - wildcard: { process.command_line: { value: "*.dll*", case_insensitive: true } }
                  minimum_should_match: 1

  # -------------------------------------------------------------------
  # Q5 (option). osquery live sur CE poste uniquement, rattaché au Case (case_ids)
  #     Les résultats s'affichent dans le Case et dans Osquery > Live queries.
  # -------------------------------------------------------------------
  - name: q5_agent
    type: kibana.request
    if: "consts.osquery_actif : true and variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: GET
      path: /api/fleet/agents
      query:
        perPage: 5
        kuery: 'local_metadata.host.hostname : "{{ variables.hote_court }}" or local_metadata.host.hostname : "{{ variables.hote }}"'

  - name: q5_agent_id
    type: data.set
    if: "consts.osquery_actif : true and variables.a_hote : oui"
    with:
      agent_id: "{% for agent in steps.q5_agent.output.items %}{% if agent.status == 'online' %}{{ agent.id }}{% break %}{% endif %}{% endfor %}"

  - name: q5_agent_ok
    type: data.set
    if: "consts.osquery_actif : true and variables.a_hote : oui"
    with:
      a_agent: "{% if variables.agent_id != blank %}oui{% else %}non{% endif %}"

  - name: q5_osquery
    type: kibana.request
    if: "consts.osquery_actif : true and variables.a_agent : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: /api/osquery/live_queries
      body:
        agent_ids: ["{{ variables.agent_id }}"]     # UNE seule cible
        case_ids: ["{{ inputs.case_id }}"]           # traçabilité : visible dans le Case
        metadata:
          workflow: "kit--malware"
          execution_id: "{{ execution.id }}"
          alerte_defender: "{{ inputs.alert_id }}"
        queries:
          - id: processus
            query: "SELECT pid, parent, name, path, cmdline, start_time FROM processes;"
          - id: connexions
            query: "SELECT pid, local_address, local_port, remote_address, remote_port, state FROM process_open_sockets WHERE remote_address NOT IN ('', '0.0.0.0', '127.0.0.1', '::', '::1');"
          - id: demarrage
            query: "SELECT name, path, source FROM startup_items;"
          - id: taches
            query: "SELECT name, action, path, enabled FROM scheduled_tasks;"
          - id: fichier
            query: "SELECT path, size, mtime, sha256 FROM hash WHERE path = '{{ variables.chemin_sql }}';"
          # Extensions navigateur (Chrome + Edge + autres Chromium, Firefox, IE)
          - id: extensions_chromium
            query: "SELECT u.username, c.browser_type, c.name, c.identifier, c.version, c.permissions, c.from_webstore, c.install_time, c.path FROM users u CROSS JOIN chrome_extensions c USING (uid);"
          - id: extensions_firefox
            query: "SELECT u.username, f.name, f.identifier, f.version, f.active, f.visible, f.source_url, f.path FROM users u CROSS JOIN firefox_addons f USING (uid);"
          - id: extensions_ie
            query: "SELECT name, registry_path, version, path FROM ie_extensions;"
          # Fichiers à extension à risque déposés ces 7 derniers jours (métadonnées + empreinte, pas de contenu)
          - id: fichiers_risque
            query: "SELECT f.path, f.size, datetime(f.mtime, 'unixepoch') AS modifie, datetime(f.btime, 'unixepoch') AS cree, h.sha256 FROM file f JOIN hash h USING (path) WHERE (f.path LIKE 'C:\\Users\\%\\Downloads\\%' OR f.path LIKE 'C:\\Users\\%\\AppData\\Local\\Temp\\%' OR f.path LIKE 'C:\\Users\\Public\\%') AND lower(f.filename) REGEXP '\\.(exe|scr|msi|js|jse|vbs|vbe|wsf|hta|ps1|bat|cmd|lnk|iso|img|vhd|dll)$' AND f.mtime > (strftime('%s', 'now') - 604800);"

  # -------------------------------------------------------------------
  # Q9. Actions malveillantes sur le poste : alertes Defender de catégorie évasion de défense
  #     (désactivation de l'antivirus, altération) ou impact (chiffrement, ransomware), dans la fenêtre.
  #     Question d'investigation : le malware a-t-il désactivé ou détruit des protections ?
  # -------------------------------------------------------------------
  - name: q9_actions
    type: elasticsearch.request
    if: "variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.defender_incident }}/_search"
      body:
        track_total_hits: true
        size: 20
        sort:
          - "@timestamp": { order: asc }
        _source: ["@timestamp", "host.name", "m365_defender.incident.alert.category", "m365_defender.incident.alert.title"]
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - terms: { m365_defender.incident.alert.category: ["DefenseEvasion", "Impact"] }
            should:
              - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
              - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
            minimum_should_match: 1

  # -------------------------------------------------------------------
  # Q10. DNS : quels noms des programmes inhabituels ont-ils demandés depuis le poste ?
  #      Programmes de Téléchargements, Temp ou Public, et interpréteurs. Les noms ordinaires de Microsoft sont écartés.
  #      Piste de tunnel DNS : un même domaine avec plus de 50 sous-noms différents.
  # -------------------------------------------------------------------
  - name: q10_dns
    type: elasticsearch.request
    if: "variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_dns }}/_search"
      body:
        runtime_mappings:
          dns_parent:
            type: keyword
            script: "if (doc['dns.question.name'].size() > 0) { String n = doc['dns.question.name'].value; if (n.endsWith('.')) { n = n.substring(0, n.length() - 1); } int b = n.lastIndexOf('.'); if (b > 0) { int c = n.lastIndexOf('.', b - 1); emit(n.substring(c + 1).toLowerCase()); } }"
        track_total_hits: true
        size: 0
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - exists: { field: dns.question.name }
              - bool:
                  should:
                    - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
                    - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
                  minimum_should_match: 1
            must_not:
              - wildcard: { dns.question.name: "*.arpa" }
              - wildcard: { dns.question.name: "*.arpa." }
        aggs:
          suspects:
            filter:
              bool:
                should:
                  - wildcard: { process.executable: { value: "*\\\\Users\\\\Public\\\\*", case_insensitive: true } }
                  - wildcard: { process.executable: { value: "*\\\\Temp\\\\*", case_insensitive: true } }
                  - wildcard: { process.executable: { value: "*\\\\Downloads\\\\*", case_insensitive: true } }
                  - wildcard: { process.executable: { value: "*\\\\AppData\\\\Roaming\\\\*", case_insensitive: true } }
                  - terms: { process.name: ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe"] }
                minimum_should_match: 1
                must_not:
                  - wildcard: { dns.question.name: { value: "*.microsoft.com", case_insensitive: true } }
                  - wildcard: { dns.question.name: { value: "*.windows.com", case_insensitive: true } }
                  - wildcard: { dns.question.name: { value: "*.digicert.com", case_insensitive: true } }
                  - wildcard: { dns.question.name: { value: "*.siem.loc", case_insensitive: true } }
                  - wildcard: { dns.question.name: { value: "wpad*", case_insensitive: true } }
                  - wildcard: { dns.question.name: { value: "localhost", case_insensitive: true } }
            aggs:
              programmes:
                terms: { field: process.executable, size: 10 }
                aggs:
                  premier: { min: { field: "@timestamp" } }
                  noms: { terms: { field: dns.question.name, size: 5 } }
          parents:
            terms: { field: dns_parent, size: 10, order: { sous_noms: desc } }
            aggs:
              sous_noms: { cardinality: { field: dns.question.name } }

  # -------------------------------------------------------------------
  # Q11. DNS : quelles machines du parc ont demandé le domaine de l'alerte, ou un nom menant à son adresse ?
  #      Complète Q7 : le pare-feu ne voit pas un domaine bloqué ou résolu sans connexion.
  # -------------------------------------------------------------------
  - name: q11_dns_parc
    type: elasticsearch.request
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_dns }}/_search"
      body:
        track_total_hits: true
        size: 0
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "now-{{ consts.propagation }}" } }
            should:
              - term: { dns.question.name: { value: "{{ variables.domaine | default: 'aucun-domaine' }}", case_insensitive: true } }
              - wildcard: { dns.question.name: { value: "*.{{ variables.domaine | default: 'aucun-domaine' }}", case_insensitive: true } }
              - term: { dns.resolved_ip: "{{ variables.ip_alerte | default: '192.0.2.1' }}" }
            minimum_should_match: 1
        aggs:
          premier: { min: { field: "@timestamp" } }
          dernier: { max: { field: "@timestamp" } }
          machines: { terms: { field: host.name, size: 20 } }
          programmes: { terms: { field: process.name, size: 10 } }
          noms: { terms: { field: dns.question.name, size: 10 } }

  # -------------------------------------------------------------------
  # Q12. Registre : le poste a-t-il reçu un démarrage automatique (clés Run, Winlogon, Lsa),
  #      ou une protection a-t-elle été désactivée (réglages de Windows Defender) ?
  # -------------------------------------------------------------------
  - name: q12_registre
    type: elasticsearch.request
    if: "variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_registre }}/_search"
      body:
        track_total_hits: true
        size: 50
        sort:
          - "@timestamp": { order: asc }
        _source: ["@timestamp", "event.code", "user.name", "process.name", "process.executable", "registry.path", "registry.data.strings"]
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - exists: { field: registry.data.strings }
              - bool:
                  should:
                    - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
                    - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
                  minimum_should_match: 1
              - bool:
                  should:
                    - wildcard: { registry.path: { value: "*\\\\CurrentVersion\\\\Run\\\\*", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\CurrentVersion\\\\RunOnce\\\\*", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\CurrentVersion\\\\RunServices*", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\Winlogon\\\\Shell", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\Winlogon\\\\Userinit", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\Control\\\\Lsa\\\\* Packages", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\Image File Execution Options\\\\*\\\\Debugger", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\Windows Defender\\\\*Disable*", case_insensitive: true } }
                    - wildcard: { registry.path: { value: "*\\\\Windows Defender\\\\Exclusions\\\\*", case_insensitive: true } }
                  minimum_should_match: 1

  - name: tri_registre
    type: data.set
    with:
      nb_registre: >-
        {% assign nombre = 0 %}{% assign vus = '¦' %}{% for doc in steps.q12_registre.output.hits.hits %}{% assign valeur_reg = doc._source.registry.data.strings | join: ' ' %}{% assign valeur_min = valeur_reg | downcase %}{% assign chemin_min = doc._source.registry.path | downcase %}{% assign anomalie = false %}{% if valeur_min contains '\\users\\public' or valeur_min contains '\\temp\\' or valeur_min contains 'powershell' or valeur_min contains 'mshta' or valeur_min contains 'wscript' or valeur_min contains ' -enc' or chemin_min contains '\\lsa\\' or chemin_min contains '\\debugger' or chemin_min contains '\\exclusions\\' %}{% assign anomalie = true %}{% elsif chemin_min contains '\\windows defender\\' %}{% unless valeur_min == '0' %}{% assign anomalie = true %}{% endunless %}{% elsif chemin_min contains '\\winlogon\\shell' %}{% unless valeur_min == 'explorer.exe' %}{% assign anomalie = true %}{% endunless %}{% elsif chemin_min contains '\\winlogon\\userinit' %}{% unless valeur_min == 'c:\\windows\\system32\\userinit.exe,' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% if doc._source.process.name == 'OneDriveSetup.exe' %}{% assign anomalie = false %}{% endif %}{% assign nomv = doc._source.registry.path | split: '\\' | last %}{% assign marque = '¦' | append: nomv | append: valeur_reg | append: '¦' %}{% if anomalie %}{% unless vus contains marque %}{% assign vus = vus | append: marque %}{% assign nombre = nombre | plus: 1 %}{% endunless %}{% endif %}{% endfor %}{{ nombre }}
      nb_tunnel: >-
        {% assign nombre = 0 %}{% for groupe in steps.q10_dns.output.aggregations.parents.buckets %}{% if groupe.sous_noms.value > 50 %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}

  # -------------------------------------------------------------------
  # Q13. PowerShell : un script a-t-il téléchargé, décodé ou désactivé quelque chose ? (4104)
  #      Seul l'extrait qui correspond est lu. Les scripts de collecte du kit (dossier d'Elastic) sont écartés.
  # -------------------------------------------------------------------
  - name: q13_powershell
    type: elasticsearch.request
    if: "variables.a_hote : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: "/{{ consts.index_powershell }}/_search"
      body:
        track_total_hits: true
        size: 20
        sort:
          - "@timestamp": { order: asc }
        _source: ["@timestamp", "user.name", "file.path", "powershell.file.script_block_id", "powershell.file.script_block_hash"]
        highlight:
          type: plain
          fields:
            powershell.file.script_block_text: { fragment_size: 160, number_of_fragments: 1, pre_tags: [""], post_tags: [""] }
        query:
          bool:
            filter:
              - range: { "@timestamp": { gte: "{{ variables.debut }}||-{{ consts.marge }}", lte: "{{ variables.fin }}||+{{ consts.marge }}" } }
              - term: { event.code: "4104" }
              - bool:
                  should:
                    - term: { host.name: { value: "{{ variables.hote }}", case_insensitive: true } }
                    - term: { host.name: { value: "{{ variables.hote_court }}", case_insensitive: true } }
                  minimum_should_match: 1
              - bool:
                  should:
                    - wildcard: { powershell.file.script_block_text: "*downloadstring" }
                    - wildcard: { powershell.file.script_block_text: "*downloadfile" }
                    - wildcard: { powershell.file.script_block_text: "*downloaddata" }
                    - wildcard: { powershell.file.script_block_text: "*webclient" }
                    - wildcard: { powershell.file.script_block_text: "*frombase64string" }
                    - wildcard: { powershell.file.script_block_text: "*amsiutils" }
                    - wildcard: { powershell.file.script_block_text: "*reflection.assembly" }
                    - match_phrase: { powershell.file.script_block_text: "iex" }
                    - match_phrase: { powershell.file.script_block_text: "Invoke-WebRequest" }
                    - match_phrase: { powershell.file.script_block_text: "MpPreference -DisableRealtimeMonitoring" }
                    - match_phrase: { powershell.file.script_block_text: "MpPreference -ExclusionPath" }
                    - match_phrase: { powershell.file.script_block_text: "MpPreference -ExclusionProcess" }
                  minimum_should_match: 1
            must_not:
              - wildcard: { file.path: { value: "C:\\\\Program Files\\\\Elastic\\\\*", case_insensitive: true } }

  # -------------------------------------------------------------------
  # Consignation : observables + rapport du scénario
  # -------------------------------------------------------------------
  # -------------------------------------------------------------------
  # Idempotence : le Case porte le tag kf-malware-<alert_id> après la première consignation.
  # Une relance sur le même Case ne réécrit ni le rapport, ni les observables.
  # -------------------------------------------------------------------
  - name: relire_case_malware
    type: cases.findCases
    with:
      owner: "securitySolution"
      tags: "kf-malware-{{ inputs.alert_id }}"
      perPage: 100

  - name: deja_traite
    type: data.set
    with:
      deja_fait: >-
        {% assign trouve = 'non' %}{% for case_lu in steps.relire_case_malware.output.cases %}{% if case_lu.id == inputs.case_id %}{% assign trouve = 'oui' %}{% endif %}{% endfor %}{{ trouve }}

  # Kibana met l'étape en échec si l'observable existe déjà (l'alerte attachée en crée aussi) :
  # on relit le Case juste avant, puis on ajoute seulement ceux qui manquent.
  - name: lire_observables
    type: kibana.request
    if: "variables.deja_fait : non"
    on-failure:
      continue: true
    with:
      method: GET
      path: "/api/cases/{{ inputs.case_id }}"

  - name: observables_manquants
    type: data.set
    with:
      obs: "¦{% for observable in steps.lire_observables.output.observables %}{{ observable.typeKey }}={{ observable.value | downcase }}¦{% endfor %}"

  - name: observables_a_ajouter
    type: data.set
    with:
      ajout_hash: "{% assign marque = '¦observable-type-file-hash=' | append: variables.sha256 | append: '¦' | downcase %}{% if variables.sha256 == blank or variables.obs contains marque %}non{% else %}oui{% endif %}"
      ajout_url: "{% assign marque = '¦observable-type-url=' | append: variables.url | append: '¦' | downcase %}{% if variables.url == blank or variables.obs contains marque %}non{% else %}oui{% endif %}"

  - name: observables
    type: cases.addObservables
    if: "variables.ajout_hash : oui and variables.deja_fait : non"
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      observables:
        - typeKey: observable-type-file-hash
          value: "{{ variables.sha256 }}"
          description: "SHA256 {{ variables.fichier_nom }} (alerte {{ inputs.alert_id }})"

  - name: observable_url
    type: cases.addObservables
    if: "variables.ajout_url : oui and variables.deja_fait : non"
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      observables:
        - typeKey: observable-type-url
          value: "{{ variables.url }}"
          description: "URL de téléchargement (alerte {{ inputs.alert_id }})"

  # -------------------------------------------------------------------
  # Lisibilité : chaque section ne contient que des faits, et n'est pas répétée si le Case l'affiche déjà à l'identique
  # -------------------------------------------------------------------
  - name: lire_commentaires
    type: kibana.request
    if: "variables.deja_fait : non"
    on-failure:
      continue: true
    with:
      method: GET
      path: "/api/cases/{{ inputs.case_id }}/comments/_find?perPage=100&sortOrder=asc"

  - name: sections
    type: data.set
    with:
      deja: "{% assign valeur = '' %}{% for commentaire in steps.lire_commentaires.output.comments %}{% assign valeur = valeur | append: commentaire.comment | append: ' ' %}{% endfor %}{{ valeur }}"
      s_exec: |-
        {% if steps.q1_execution.output.hits.hits[0] %}### Le fichier a été exécuté
        | Heure | Commande | Compte |
        |---|---|---|
        {% for doc in steps.q1_execution.output.hits.hits %}| {{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | `{{ doc._source.process.command_line | default: doc._source.process.executable | truncate: 400 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | {{ doc._source.user.name | default: '-' }} |
        {% endfor %}{% endif %}{% assign nb = steps.q1_execution.output.hits.hits | size %}{% if steps.q1_execution.output.hits.total.value > nb %}
        _{{ nb }} évènements lus sur {{ steps.q1_execution.output.hits.total.value }} : liste incomplète, voir l'exécution._
        {% endif %}
      s_persist: |-
        {% assign deb = variables.debut | date: '%s' | plus: 0 %}{% assign nb_inhab = variables.nb_inhabituel | plus: 0 %}{% if nb_inhab > 0 %}### Programmes qui démarrent seuls sur `{{ variables.hote_court | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`
        | Heure | Type | Nom | Programme lancé | Par | Signe |
        |---|---|---|---|---|---|
        {% assign vus = '¦' %}{% for doc in steps.q2_persistance.output.hits.hits %}{% assign donnees_evt = doc._source.winlog.event_data %}{% assign commande = donnees_evt.ImagePath | default: donnees_evt.ServiceFileName %}{% if commande == blank and donnees_evt.TaskContent != blank %}{% assign commande = donnees_evt.TaskContent | split: '<Command>' | slice: 1, 1 | join: '' | split: '</Command>' | first %}{% endif %}{% assign en_minuscules = commande | downcase %}{% assign anomalie = false %}{% if en_minuscules contains '\\users\\' or en_minuscules contains '\\temp\\' or en_minuscules contains 'powershell' or en_minuscules contains '%comspec%' or en_minuscules contains 'cmd /c' or en_minuscules contains 'cmd.exe /c' or en_minuscules contains ' -enc' %}{% assign anomalie = true %}{% elsif en_minuscules contains '\\programdata\\' %}{% unless en_minuscules contains '\\programdata\\microsoft\\windows defender' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% assign nom = donnees_evt.ServiceName | default: donnees_evt.TaskName | default: '-' %}{% assign cle = '¦' | append: nom | append: ' ' | append: commande | append: '¦' %}{% assign inhabituel = anomalie %}{% if inhabituel %}{% unless vus contains cle %}{% assign vus = vus | append: nom | append: ' ' | append: commande | append: '¦' %}| {{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | {% if doc._source.event.code == '4698' %}Tâche{% else %}Service{% endif %} | `{{ nom | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | `{{ commande | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | {{ doc._source.user.name | default: '-' }} | **emplacement anormal** |
        {% endunless %}{% endif %}{% endfor %}{% endif %}{% assign vus = '¦' %}{% assign nombre = 0 %}{% for doc in steps.q2_persistance.output.hits.hits %}{% assign donnees_evt = doc._source.winlog.event_data %}{% assign commande = donnees_evt.ImagePath | default: donnees_evt.ServiceFileName %}{% if commande == blank and donnees_evt.TaskContent != blank %}{% assign commande = donnees_evt.TaskContent | split: '<Command>' | slice: 1, 1 | join: '' | split: '</Command>' | first %}{% endif %}{% assign en_minuscules = commande | downcase %}{% assign anomalie = false %}{% if en_minuscules contains '\\users\\' or en_minuscules contains '\\temp\\' or en_minuscules contains 'powershell' or en_minuscules contains '%comspec%' or en_minuscules contains 'cmd /c' or en_minuscules contains 'cmd.exe /c' or en_minuscules contains ' -enc' %}{% assign anomalie = true %}{% elsif en_minuscules contains '\\programdata\\' %}{% unless en_minuscules contains '\\programdata\\microsoft\\windows defender' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% assign nom = donnees_evt.ServiceName | default: donnees_evt.TaskName | default: '-' %}{% assign cle = '¦' | append: nom | append: ' ' | append: commande | append: '¦' %}{% assign inhabituel = anomalie %}{% assign heure = doc._source['@timestamp'] | date: '%s' | plus: 0 %}{% if heure >= deb %}{% unless inhabituel or vus contains cle %}{% assign vus = vus | append: nom | append: ' ' | append: commande | append: '¦' %}{% assign nombre = nombre | plus: 1 %}{% if nombre == 1 %}{% if nb_inhab == 0 %}### Installations après l'alerte sur `{{ variables.hote_court | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`
        | Heure | Type | Nom | Programme lancé | Par | Signe |
        |---|---|---|---|---|---|
        {% endif %}{% endif %}{% if nombre <= 10 %}| {{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | {% if doc._source.event.code == '4698' %}Tâche{% else %}Service{% endif %} | {{ nom | replace: '\\Microsoft\\Windows\\', '' | strip_newlines | replace: '|', '│' }} | `{{ commande | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | {{ doc._source.user.name | default: '-' }} | à trier |
        {% endif %}{% endunless %}{% endif %}{% endfor %}{% if nombre > 10 %}| - | - | et {{ nombre | minus: 10 }} autre(s) | voir l'exécution | - | à trier |
        {% endif %}{% assign nb = steps.q2_persistance.output.hits.hits | size %}{% if steps.q2_persistance.output.hits.total.value > nb %}
        _{{ nb }} évènements lus sur {{ steps.q2_persistance.output.hits.total.value }} : liste incomplète, voir l'exécution._
        {% endif %}
      s_reseau: |-
        {% assign agg_reseau = steps.q3_reseau.output.aggregations %}{% if agg_reseau.vers_ip.doc_count > 0 %}### Contact avec l'adresse citée par l'alerte
        | Destination | Flux | Premier contact |
        |---|---|---|
        | **{{ variables.ip_alerte }}** | {{ agg_reseau.vers_ip.doc_count }} | {{ agg_reseau.vers_ip.premier.value_as_string | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }} |

        {% endif %}{% if agg_reseau.vers_domaine.doc_count > 0 %}### Accès au domaine `{{ variables.domaine | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`
        | Flux | Premier contact | Action du pare-feu |
        |---|---|---|
        | {{ agg_reseau.vers_domaine.doc_count }} | {{ agg_reseau.vers_domaine.premier.value_as_string | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }} | {% for groupe in agg_reseau.vers_domaine.actions.buckets %}{{ groupe.key }} ({{ groupe.doc_count }}){% unless forloop.last %}, {% endunless %}{% endfor %} |

        {% endif %}{% if agg_reseau.avant.doc_count > 0 %}{% assign deja_vus_av = '¦' %}{% for groupe in agg_reseau.avant.ips.buckets %}{% assign deja_vus_av = deja_vus_av | append: groupe.key | append: '¦' %}{% endfor %}{% assign nombre = 0 %}{% for groupe in agg_reseau.apres.toutes.buckets %}{% assign marque = '¦' | append: groupe.key | append: '¦' %}{% if groupe.doc_count > 5 %}{% unless deja_vus_av contains marque %}{% assign nombre = nombre | plus: 1 %}{% if nombre == 1 %}### Nouvelles destinations contactées souvent depuis `{{ variables.hote_court | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`
        | Premier contact | Destination | Pays | Flux | Ports | Signe |
        |---|---|---|---|---|---|
        {% endif %}{% if nombre <= 10 %}| {{ groupe.premier.value_as_string | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | {{ groupe.key }} | {{ groupe.pays.buckets[0].key | default: '-' }} | {{ groupe.doc_count }} | {% for groupe_2 in groupe.ports.buckets %}{{ groupe_2.key }}{% unless forloop.last %}, {% endunless %}{% endfor %} | **serveur C2 possible** |
        {% endif %}{% endunless %}{% endif %}{% endfor %}{% if nombre > 10 %}| - | et {{ nombre | minus: 10 }} autre(s), voir l'exécution | - | - | - | - |
        {% endif %}{% if nombre > 0 %}
        {% endif %}{% endif %}{% if agg_reseau.apres.rares.buckets[0] %}### Destinations peu contactées après l'alerte depuis `{{ variables.hote_court | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`
        | Premier contact | Destination | Pays | Ports | Pare-feu |
        |---|---|---|---|---|
        {% for groupe in agg_reseau.apres.rares.buckets limit: 10 %}| {{ groupe.premier.value_as_string | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | {{ groupe.key }} | {{ groupe.pays.buckets[0].key | default: '-' }} | {% for groupe_2 in groupe.ports.buckets %}{{ groupe_2.key }}{% unless forloop.last %}, {% endunless %}{% endfor %} | {% for groupe_2 in groupe.actions.buckets %}{% case groupe_2.key %}{% when 'accept' %}autorisé{% when 'deny' %}**refusé**{% else %}{{ groupe_2.key }}{% endcase %}{% unless forloop.last %}, {% endunless %}{% endfor %} |
        {% endfor %}{% assign nombre = agg_reseau.apres.rares.buckets | size %}{% if nombre > 10 %}| - | et {{ nombre | minus: 10 }} autre(s), voir l'exécution | - | - | - |
        {% endif %}{% endif %}
      s_propag: |-
        {% if steps.q4_propagation.output.aggregations.postes.buckets[1] %}### Le fichier `{{ variables.fichier_nom | default: variables.sha256 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` sur d'autres machines (30 jours)
        | Machine | Alertes |
        |---|---|
        {% for groupe in steps.q4_propagation.output.aggregations.postes.buckets %}| {{ groupe.noms.buckets[0].key | default: groupe.key }} | {{ groupe.doc_count }} |
        {% endfor %}{% endif %}
      s_domaine: |-
        {% assign agg_historique_domaine = steps.q7_historique_domaine.output.aggregations %}{% if steps.q7_historique_domaine.output.hits.total.value > 0 %}### Qui d'autre a contacté `{{ variables.domaine | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` ? (30 jours)
        | Machines internes | Du | Au |
        |---|---|---|
        | **{{ agg_historique_domaine.nb_ip.value }}** : {% for groupe in agg_historique_domaine.ip_internes.buckets %}{{ groupe.key }} ({{ groupe.doc_count }}){% unless forloop.last %}, {% endunless %}{% endfor %} | {{ agg_historique_domaine.premier.value_as_string | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }} | {{ agg_historique_domaine.dernier.value_as_string | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }} |{% endif %}
      s_lances: |-
        {% assign deb = variables.debut | date: '%s' | plus: 0 %}{% assign nombre = 0 %}{% for tour in (1..2) %}{% for doc in steps.q8_extensions_risque.output.hits.hits %}{% assign parent = doc._source.process.parent.executable | downcase %}{% assign ignore = false %}{% if parent == 'c:\\windows\\sysmon64.exe' %}{% assign ignore = true %}{% endif %}{% assign heure = doc._source['@timestamp'] | date: '%s' | plus: 0 %}{% assign niveau_t = 2 %}{% if heure >= deb %}{% assign niveau_t = 1 %}{% endif %}{% unless ignore %}{% if niveau_t == tour %}{% assign nombre = nombre | plus: 1 %}{% if nombre == 1 %}### Programmes lancés depuis Téléchargements, Temp ou Public sur `{{ variables.hote_court | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`
        | Heure | Commande | Compte |
        |---|---|---|
        {% endif %}{% if nombre <= 20 %}| {{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }}{% if niveau_t == 2 %} (avant l'alerte){% endif %} | `{{ doc._source.process.command_line | default: doc._source.process.executable | truncate: 400 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | {{ doc._source.user.name | default: '-' }} |
        {% endif %}{% endif %}{% endunless %}{% endfor %}{% endfor %}{% if nombre > 20 %}| - | et {{ nombre | minus: 20 }} autre(s), voir l'exécution | - |
        {% endif %}{% assign nb = steps.q8_extensions_risque.output.hits.hits | size %}{% if steps.q8_extensions_risque.output.hits.total.value > nb %}
        _{{ nb }} évènements lus sur {{ steps.q8_extensions_risque.output.hits.total.value }} : liste incomplète, voir l'exécution._
        {% endif %}
      s_actions: |-
        {% if steps.q9_actions.output.hits.hits[0] %}### Autres alertes d'évasion ou d'impact sur ce poste
        | Heure | Alerte | Catégorie |
        |---|---|---|
        {% for doc in steps.q9_actions.output.hits.hits %}| {{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | {{ doc._source.m365_defender.incident.alert.title | strip_newlines | replace: '|', '│' }} | {{ doc._source.m365_defender.incident.alert.category }} |
        {% endfor %}{% endif %}
      s_dns: |-
        {% assign agg_dns = steps.q10_dns.output.aggregations %}{% if agg_dns.suspects.programmes.buckets[0] %}### Noms demandés au DNS par des programmes inhabituels
        | Première demande | Programme | Noms demandés | Nombre |
        |---|---|---|---|
        {% for groupe in agg_dns.suspects.programmes.buckets %}| {{ groupe.premier.value_as_string | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | `{{ groupe.key | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | {% for groupe_3 in groupe.noms.buckets %}`{{ groupe_3.key | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`{% unless forloop.last %}, {% endunless %}{% endfor %} | {{ groupe.doc_count }} |
        {% endfor %}
        {% endif %}{% assign valeur = 0 %}{% for groupe in agg_dns.parents.buckets %}{% if groupe.sous_noms.value > 50 %}{% assign valeur = valeur | plus: 1 %}{% if valeur == 1 %}### Tunnel DNS possible
        | Domaine | Sous-noms différents | Demandes |
        |---|---|---|
        {% endif %}| **{{ groupe.key | strip_newlines | replace: '|', '│' | replace: '`', "'" }}** | {{ groupe.sous_noms.value }} | {{ groupe.doc_count }} |
        {% endif %}{% endfor %}
      s_dns_parc: |-
        {% assign agg_dns_parc = steps.q11_dns_parc.output.aggregations %}{% if steps.q11_dns_parc.output.hits.total.value > 0 %}### Qui a demandé ce nom au DNS ? (30 jours)
        | Nom demandé | Machines | Programmes | Première demande |
        |---|---|---|---|
        | {% for groupe in agg_dns_parc.noms.buckets %}`{{ groupe.key | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`{% unless forloop.last %}, {% endunless %}{% endfor %} | **{{ agg_dns_parc.machines.buckets | size }}** : {% for groupe in agg_dns_parc.machines.buckets %}{{ groupe.key }} ({{ groupe.doc_count }}){% unless forloop.last %}, {% endunless %}{% endfor %} | {% for groupe in agg_dns_parc.programmes.buckets %}{{ groupe.key | strip_newlines | replace: '|', '│' | replace: '`', "'" }}{% unless forloop.last %}, {% endunless %}{% endfor %} | {{ agg_dns_parc.premier.value_as_string | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }} |
        {% endif %}
      s_registre: |-
        {% assign nb_rares = variables.nb_registre | plus: 0 %}{% if nb_rares > 0 %}### Registre : démarrage automatique ou protection modifiée
        | Heure | Clé | Valeur écrite | Par | Compte |
        |---|---|---|---|---|
        {% assign vus = '¦' %}{% assign nombre = 0 %}{% for doc in steps.q12_registre.output.hits.hits %}{% assign valeur_reg = doc._source.registry.data.strings | join: ' ' %}{% assign valeur_min = valeur_reg | downcase %}{% assign chemin_min = doc._source.registry.path | downcase %}{% assign anomalie = false %}{% if valeur_min contains '\\users\\public' or valeur_min contains '\\temp\\' or valeur_min contains 'powershell' or valeur_min contains 'mshta' or valeur_min contains 'wscript' or valeur_min contains ' -enc' or chemin_min contains '\\lsa\\' or chemin_min contains '\\debugger' or chemin_min contains '\\exclusions\\' %}{% assign anomalie = true %}{% elsif chemin_min contains '\\windows defender\\' %}{% unless valeur_min == '0' %}{% assign anomalie = true %}{% endunless %}{% elsif chemin_min contains '\\winlogon\\shell' %}{% unless valeur_min == 'explorer.exe' %}{% assign anomalie = true %}{% endunless %}{% elsif chemin_min contains '\\winlogon\\userinit' %}{% unless valeur_min == 'c:\\windows\\system32\\userinit.exe,' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% if doc._source.process.name == 'OneDriveSetup.exe' %}{% assign anomalie = false %}{% endif %}{% assign nomv = doc._source.registry.path | split: '\\' | last %}{% assign marque = '¦' | append: nomv | append: valeur_reg | append: '¦' %}{% if anomalie %}{% unless vus contains marque %}{% assign vus = vus | append: marque %}{% assign nombre = nombre | plus: 1 %}{% if nombre <= 10 %}| {{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | `{{ doc._source.registry.path | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | `{{ valeur_reg | truncate: 300 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | {{ doc._source.process.name | default: '-' }} | {{ doc._source.user.name | default: '-' }} |
        {% endif %}{% endunless %}{% endif %}{% endfor %}{% if nombre > 10 %}| - | et {{ nombre | minus: 10 }} autre(s), voir l'exécution | - | - | - |
        {% endif %}{% endif %}{% assign nb = steps.q12_registre.output.hits.hits | size %}{% if steps.q12_registre.output.hits.total.value > nb %}
        _{{ nb }} évènements lus sur {{ steps.q12_registre.output.hits.total.value }} : liste incomplète, voir l'exécution._
        {% endif %}
      s_powershell: |-
        {% if steps.q13_powershell.output.hits.hits[0] %}### Scripts PowerShell à examiner
        | Heure | Compte | Script | Extrait |
        |---|---|---|---|
        {% assign vus = '¦' %}{% for doc in steps.q13_powershell.output.hits.hits %}{% assign extrait = doc.highlight['powershell.file.script_block_text'] | join: ' ' %}{% assign marque = '¦' | append: doc._source.powershell.file.script_block_hash | append: '¦' %}{% unless vus contains marque %}{% assign vus = vus | append: marque %}| {{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }} | {{ doc._source.user.name | default: '-' }} | `{{ doc._source.file.path | default: 'tapé ou en mémoire' | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | `{{ extrait | truncate: 200 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` |
        {% endunless %}{% endfor %}{% endif %}{% assign nb = steps.q13_powershell.output.hits.hits | size %}{% if steps.q13_powershell.output.hits.total.value > nb %}
        _{{ nb }} évènements lus sur {{ steps.q13_powershell.output.hits.total.value }} : liste incomplète, voir l'exécution._
        {% endif %}
      s_nav: |-
        {% assign deb = variables.debut | date: '%s' | plus: 0 %}{% assign liste = '' %}{% for doc in steps.q6_navigation.output.hits.hits %}{% assign heure = doc._source['@timestamp'] | date: '%s' | plus: 0 %}{% if heure <= deb %}{% if liste != '' %}{% assign liste = liste | append: ', ' %}{% endif %}{% assign liste = liste | append: doc._source.url.domain %}{% endif %}{% endfor %}{% if variables.a_url == 'oui' and liste != '' %}### D'où venait le téléchargement ?
        | Domaines visités dans les {{ consts.avant_dl }} avant l'alerte, du plus récent au plus ancien |
        |---|
        | {{ liste }} |{% endif %}

  # -------------------------------------------------------------------
  # Évaluation : la gravité vient des faits trouvés, jamais du seul titre de l'alerte
  # -------------------------------------------------------------------
  - name: evaluation
    type: data.set
    with:
      niveau: >-
        {%- assign rate = false -%}{%- if steps.q10_dns.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q11_dns_parc.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q12_registre.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q13_powershell.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q0_journaux.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q1_execution.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q2_persistance.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q3_reseau.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q4_propagation.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q6_navigation.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q7_historique_domaine.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q8_extensions_risque.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q9_actions.error -%}{%- assign rate = true -%}{%- endif -%}{%- capture niveau_net -%}{%- assign nb_inhab = variables.nb_inhabituel | plus: 0 -%}{%- assign nb_rares = variables.nb_registre | plus: 0 -%}{%- assign nb_total = variables.nb_tunnel | plus: 0 -%}{%- assign lances = 0 -%}{%- for doc in steps.q8_extensions_risque.output.hits.hits -%}{% assign parent = doc._source.process.parent.executable | downcase %}{% assign ignore = false %}{% if parent == 'c:\\windows\\sysmon64.exe' %}{% assign ignore = true %}{% endif %}{%- unless ignore -%}{%- assign lances = lances | plus: 1 -%}{%- endunless -%}{%- endfor -%}{%- if steps.q1_execution.output.hits.total.value > 0 or nb_inhab > 0 or steps.q4_propagation.output.aggregations.postes.buckets[1] -%}critique{%- elsif steps.q2_persistance.output.aggregations.apres.doc_count > 0 or lances > 0 or steps.q7_historique_domaine.output.aggregations.nb_ip.value > 1 or nb_rares > 0 or nb_total > 0 or steps.q10_dns.output.aggregations.suspects.doc_count > 0 or steps.q11_dns_parc.output.hits.total.value > 0 or steps.q13_powershell.output.hits.total.value > 0 -%}suspect{%- else -%}contenu{%- endif -%}{%- endcapture -%}{%- assign niveau_net = niveau_net | strip -%}{%- if niveau_net == 'contenu' and rate -%}incomplet{%- else -%}{{- niveau_net -}}{%- endif -%}
      constat: >-
        {%- assign rate = false -%}{%- if steps.q10_dns.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q11_dns_parc.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q12_registre.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q13_powershell.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q0_journaux.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q1_execution.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q2_persistance.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q3_reseau.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q4_propagation.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q6_navigation.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q7_historique_domaine.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q8_extensions_risque.error -%}{%- assign rate = true -%}{%- endif -%}{%- if steps.q9_actions.error -%}{%- assign rate = true -%}{%- endif -%}{%- assign nb_inhab = variables.nb_inhabituel | plus: 0 -%}{%- assign liste = '' -%}{%- for doc in steps.q8_extensions_risque.output.hits.hits -%}{%- assign candidat = doc._source.process.command_line | downcase -%}{%- if candidat contains 'http://' or candidat contains 'https://' -%}{%- capture valeur -%}téléchargement en ligne de commande par `{{ doc._source.user.name | strip_newlines | replace: '`', "'" }}` le {{ doc._source['@timestamp'] | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }}, {%- endcapture -%}{%- assign liste = liste | append: valeur | append: ' ' -%}{%- break -%}{%- endif -%}{%- endfor -%}{%- if nb_inhab > 0 -%}{%- assign chemin = '' -%}{%- assign utilisateurs = '' -%}{%- for doc in steps.q2_persistance.output.hits.hits -%}{% assign donnees_evt = doc._source.winlog.event_data %}{% assign commande = donnees_evt.ImagePath | default: donnees_evt.ServiceFileName %}{% if commande == blank and donnees_evt.TaskContent != blank %}{% assign commande = donnees_evt.TaskContent | split: '<Command>' | slice: 1, 1 | join: '' | split: '</Command>' | first %}{% endif %}{% assign en_minuscules = commande | downcase %}{% assign anomalie = false %}{% if en_minuscules contains '\\users\\' or en_minuscules contains '\\temp\\' or en_minuscules contains 'powershell' or en_minuscules contains '%comspec%' or en_minuscules contains 'cmd /c' or en_minuscules contains 'cmd.exe /c' or en_minuscules contains ' -enc' %}{% assign anomalie = true %}{% elsif en_minuscules contains '\\programdata\\' %}{% unless en_minuscules contains '\\programdata\\microsoft\\windows defender' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% assign nom = donnees_evt.ServiceName | default: donnees_evt.TaskName | default: '-' %}{% assign cle = '¦' | append: nom | append: ' ' | append: commande | append: '¦' %}{% assign inhabituel = anomalie %}{%- if inhabituel -%}{%- assign poste = commande | split: '.exe' | first | append: '.exe¦' -%}{%- assign chemin = chemin | append: poste -%}{%- if doc._source.user.name != blank -%}{%- assign utilisateurs = utilisateurs | append: doc._source.user.name | append: '¦' -%}{%- endif -%}{%- endif -%}{%- endfor -%}{%- capture valeur -%}programme qui démarre seul depuis un dossier anormal : `{{ chemin | split: '¦' | uniq | join: ', ' | strip_newlines | replace: '`', "'" }}` (via {% assign poste = variables.noms_inhabituels | split: '¦' %}{% for nom in poste %}{% if nom != blank %}{{ nom | split: '\\' | last }}{% unless forloop.last %}, {% endunless %}{% endif %}{% endfor %}, installé par {{ utilisateurs | split: '¦' | uniq | join: ', ' | default: 'compte inconnu' }}){%- endcapture -%}{%- assign liste = liste | append: valeur | append: ', ' -%}{%- endif -%}{%- if steps.q3_reseau.output.aggregations.vers_ip.doc_count > 0 -%}{%- capture valeur -%}contact avec l'adresse de l'alerte {{ variables.ip_alerte }}{%- endcapture -%}{%- assign liste = liste | append: valeur | append: ', ' -%}{%- endif -%}{%- if variables.a_fichier == 'oui' -%}{%- capture valeur -%}fichier de l'alerte {{ variables.fichier_nom | strip_newlines | replace: '`', "'" | truncate: 120 }} {% if steps.q1_execution.output.hits.total.value > 0 %}**exécuté**{% elsif steps.q1_execution.error or steps.q0_journaux.error %}: exécution inconnue (recherche en erreur){% elsif variables.a_hote == 'non' %}: exécution non recherchée (machine inconnue){% elsif steps.q0_journaux.output.hits.total.value > 0 %}sans trace d'exécution{% else %}: exécution non vérifiable{% endif %}{%- endcapture -%}{%- assign liste = liste | append: valeur | append: ', ' -%}{%- endif -%}{%- if steps.q4_propagation.output.aggregations.postes.buckets[1] -%}{%- capture valeur -%}{% for groupe in steps.q4_propagation.output.aggregations.postes.buckets %}{% assign marque = groupe.noms.buckets[0].key | default: groupe.key | split: '.' | first | downcase %}{% unless marque == variables.hote_court %}{{ marque }} {% endunless %}{% endfor %}{%- endcapture -%}{%- assign valeur = valeur | strip | replace: ' ', ', ' -%}{%- assign liste = liste | append: 'même fichier signalé sur ' | append: valeur | append: ', ' -%}{%- endif -%}{%- assign nb_rares = variables.nb_registre | plus: 0 -%}{%- assign nb_total = variables.nb_tunnel | plus: 0 -%}{%- if nb_rares > 0 -%}{%- assign liste = liste | append: nb_rares | append: ' clé(s) de registre à examiner, ' -%}{%- endif -%}{%- if nb_total > 0 -%}{%- assign liste = liste | append: 'tunnel DNS possible, ' -%}{%- endif -%}{%- if steps.q11_dns_parc.output.hits.total.value > 0 -%}{%- assign valeur = steps.q11_dns_parc.output.aggregations.machines.buckets | size -%}{%- assign liste = liste | append: 'domaine ou adresse de l’alerte demandé au DNS par ' | append: valeur | append: ' machine(s), ' -%}{%- endif -%}{%- if steps.q13_powershell.output.hits.total.value > 0 -%}{%- assign liste = liste | append: 'PowerShell à examiner, ' -%}{%- endif -%}{%- if steps.q10_dns.output.aggregations.suspects.doc_count > 0 -%}{%- assign liste = liste | append: 'DNS demandé par un programme inhabituel, ' -%}{%- endif -%}{%- if liste == '' -%}{%- assign lances = 0 -%}{%- for doc in steps.q8_extensions_risque.output.hits.hits -%}{% assign parent = doc._source.process.parent.executable | downcase %}{% assign ignore = false %}{% if parent == 'c:\\windows\\sysmon64.exe' %}{% assign ignore = true %}{% endif %}{%- unless ignore -%}{%- assign lances = lances | plus: 1 -%}{%- endunless -%}{%- endfor -%}{%- if lances > 0 -%}{%- assign liste = liste | append: lances | append: ' programme(s) lancé(s) depuis Téléchargements, Temp ou Public, ' -%}{%- endif -%}{%- if steps.q2_persistance.output.aggregations.apres.doc_count > 0 -%}{%- assign liste = liste | append: 'installations après l’alerte, à trier, ' -%}{%- endif -%}{%- if steps.q7_historique_domaine.output.aggregations.nb_ip.value > 1 -%}{%- assign liste = liste | append: 'domaine contacté par plusieurs machines, ' -%}{%- endif -%}{%- endif -%}{%- if liste == '' -%}{%- assign liste = 'rien d’anormal dans les journaux disponibles, ' -%}{%- endif -%}`{{ variables.hote_court | default: 'machine inconnue' | strip_newlines | replace: '`', "'" }}` : {{ liste | append: '§' | replace: ', §', '' }}{%- if rate -%}{{ ' ' }}- **recherche en erreur, résultat incomplet**{%- endif -%}
      # questions posées à l'analyste, séparées par ~~ ; le kit ne décide et ne bloque rien
      decision: >-
        {%- assign nb_inhab = variables.nb_inhabituel | plus: 0 -%}{%- if variables.hote_court != blank -%}{%- if nb_inhab > 0 or steps.q1_execution.output.hits.total.value > 0 -%}Isoler `{{ variables.hote_court | strip_newlines | replace: '`', "'" }}` ?~~{%- endif -%}{%- endif -%}{%- if nb_inhab > 0 -%}{%- assign utilisateurs = '' -%}{%- for doc in steps.q2_persistance.output.hits.hits -%}{% assign donnees_evt = doc._source.winlog.event_data %}{% assign commande = donnees_evt.ImagePath | default: donnees_evt.ServiceFileName %}{% if commande == blank and donnees_evt.TaskContent != blank %}{% assign commande = donnees_evt.TaskContent | split: '<Command>' | slice: 1, 1 | join: '' | split: '</Command>' | first %}{% endif %}{% assign en_minuscules = commande | downcase %}{% assign anomalie = false %}{% if en_minuscules contains '\\users\\' or en_minuscules contains '\\temp\\' or en_minuscules contains 'powershell' or en_minuscules contains '%comspec%' or en_minuscules contains 'cmd /c' or en_minuscules contains 'cmd.exe /c' or en_minuscules contains ' -enc' %}{% assign anomalie = true %}{% elsif en_minuscules contains '\\programdata\\' %}{% unless en_minuscules contains '\\programdata\\microsoft\\windows defender' %}{% assign anomalie = true %}{% endunless %}{% endif %}{% assign nom = donnees_evt.ServiceName | default: donnees_evt.TaskName | default: '-' %}{% assign cle = '¦' | append: nom | append: ' ' | append: commande | append: '¦' %}{% assign inhabituel = anomalie %}{%- if inhabituel and doc._source.user.name != blank -%}{%- assign utilisateurs = utilisateurs | append: doc._source.user.name | append: '¦' -%}{%- endif -%}{%- endfor -%}{%- assign utilisateurs = utilisateurs | split: '¦' | uniq -%}{%- for element_us in utilisateurs -%}Suspendre le compte `{{ element_us | strip_newlines | replace: '`', "'" }}` ?~~{%- endfor -%}{%- endif -%}{%- if steps.q4_propagation.output.aggregations.postes.buckets[1] -%}{%- for groupe in steps.q4_propagation.output.aggregations.postes.buckets -%}{%- assign marque = groupe.noms.buckets[0].key | default: groupe.key | split: '.' | first | downcase -%}{%- unless marque == variables.hote_court -%}Vérifier aussi `{{ marque | strip_newlines | replace: '`', "'" }}` ?~~{%- endunless -%}{%- endfor -%}{%- endif -%}
      machine: "{{ variables.hote_court }}"

  # -------------------------------------------------------------------
  # Preuve de CE kit : un fichier par question, une opération dans la chaîne de possession du dossier.
  # Une étape non lancée n'a pas de résultat : le récepteur ne crée alors aucun fichier.
  # -------------------------------------------------------------------
  - name: preserver_kit
    type: http
    if: "variables.deja_fait : non"
    on-failure:
      retry:
        max-attempts: 3
        delay: 5s
      continue: true
    with:
      url: "{{ consts.recepteur_url }}/preuve"
      method: POST
      headers:
        Content-Type: application/json
      body:
        case_id: "{{ inputs.case_id }}"
        execution_id: "{{ execution.id }}"
        execute_par: "{{ execution.executedBy }}"
        workflow_id: "{{ workflow.id }}"
        workflow_nom: "{{ workflow.name }}"
        alert_id: "{{ inputs.alert_id }}"
        operation: kit
        kit: malware
        machine: "{{ variables.hote_court }}"
        compte: "{{ variables.compte }}"
        incident_defender: "{{ steps.lire_alerte.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}"
        resultats_machine:
          journaux: "${{ steps.q0_journaux.output }}"
          execution: "${{ steps.q1_execution.output }}"
          persistance: "${{ steps.q2_persistance.output }}"
          reseau: "${{ steps.q3_reseau.output }}"
          navigation: "${{ steps.q6_navigation.output }}"
          fichiers_risque: "${{ steps.q8_extensions_risque.output }}"
          actions: "${{ steps.q9_actions.output }}"
          dns: "${{ steps.q10_dns.output }}"
          registre: "${{ steps.q12_registre.output }}"
          powershell: "${{ steps.q13_powershell.output }}"
        resultats:
          propagation: "${{ steps.q4_propagation.output }}"
          historique_domaine: "${{ steps.q7_historique_domaine.output }}"
          dns_parc: "${{ steps.q11_dns_parc.output }}"
          conclusion:
            niveau: "{{ variables.niveau | strip }}"
            constat: "{{ variables.constat | strip }}"
            decision: "{{ variables.decision | strip }}"

  - name: preuve_kit
    type: data.set
    if: "variables.deja_fait : non"
    with:
      ligne_preuve: >-
        {%- assign sortie_preserver_kit = steps.preserver_kit.output -%}{%- if sortie_preserver_kit.data -%}{%- assign sortie_preserver_kit = sortie_preserver_kit.data -%}{%- endif -%}
        {%- if sortie_preserver_kit.operation -%}Preuve : opération {{ sortie_preserver_kit.operation }}{% if sortie_preserver_kit.etat != 'complet' %} (**{{ sortie_preserver_kit.etat }}** : {{ sortie_preserver_kit.detail }}){% endif %}{% unless sortie_preserver_kit.smb_sha256_ok %}, **copie SMB en échec**{% endunless %}, SHA-256 `{{ sortie_preserver_kit.sha256 }}`.
        {%- elsif sortie_preserver_kit.sha256 -%}Preuve : `{{ sortie_preserver_kit.fichier }}`, SHA-256 `{{ sortie_preserver_kit.sha256 }}` (récepteur trop ancien).
        {%- else -%}**Preuve de ce kit NON préservée** : le récepteur n'a pas accepté l'envoi.{%- endif -%}

  - name: rapport
    type: cases.addComment
    if: "variables.deja_fait : non"
    on-failure:
      # Kibana refuse un commentaire de plus de 30 000 caractères : le constat doit arriver quand même
      fallback:
        - name: rapport_secours
          type: cases.addComment
          with:
            case_id: "{{ inputs.case_id }}"
            comment: |
              ## Rapport complet refusé par Kibana (sans doute trop long)
              **{{ variables.niveau }}** - {{ variables.constat | truncate: 3000 }}

              _[Résultats complets]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      comment: |
        ## Malware : {{ variables.titre }}
        {% assign neuf = false %}{% assign phrase = variables.s_dns | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_dns_parc | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_registre | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_powershell | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_exec | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_persist | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_reseau | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_propag | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_domaine | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_lances | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_actions | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign phrase = variables.s_nav | strip %}{% if phrase != blank %}{% unless variables.deja contains phrase %}{% assign neuf = true %}{% endunless %}{% endif %}{% assign deja_vu = false %}{% assign phrase = variables.s_dns | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_dns_parc | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_registre | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_powershell | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_exec | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_persist | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_reseau | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_propag | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_domaine | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_lances | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_actions | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% assign phrase = variables.s_nav | strip %}{% if phrase != blank %}{% assign deja_vu = true %}{% endif %}{% if variables.niveau == 'contenu' %}**Aucune trace supplémentaire**{% elsif variables.niveau == 'incomplet' %}**Analyse incomplète**{% else %}**{{ variables.niveau | capitalize }}**{% endif %}{% unless neuf %}{% if deja_vu %} - rien de nouveau, mêmes traces que le rapport plus haut{% else %} - {{ variables.constat }}{% endif %}{% endunless %}

        {% assign repondu = '' %}{% assign phrase = variables.s_exec | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'exécution du fichier, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_persist | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'persistance, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_reseau | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'réseau, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_propag | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'autres machines, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_domaine | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'historique du domaine, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_lances | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'programmes lancés, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_actions | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'évasion et impact, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_nav | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'navigation, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_dns | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'DNS du poste, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_dns_parc | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'DNS du parc, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_registre | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'registre, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign phrase = variables.s_powershell | strip %}{% if phrase != blank %}{% if variables.deja contains phrase %}{% assign repondu = repondu | append: 'PowerShell, ' %}{% else %}{{ phrase }}

        {% endif %}{% endif %}{% assign non_recherche = '' %}{% assign vide = '' %}{% assign non_concluant = '' %}{% assign en_erreur = '' %}{% if variables.a_hote == 'non' %}{% assign non_recherche = non_recherche | append: 'tout ce qui concerne la machine (aucune machine), ' %}{% endif %}{% if variables.a_fichier == 'non' %}{% assign non_recherche = non_recherche | append: 'exécution (aucun fichier), ' %}{% endif %}{% if variables.a_hash == 'non' %}{% assign non_recherche = non_recherche | append: 'autres machines (aucune empreinte), ' %}{% endif %}{% if variables.a_url == 'non' %}{% assign non_recherche = non_recherche | append: 'domaine (aucune URL), ' %}{% endif %}{% if steps.q6_navigation.error %}{% assign en_erreur = en_erreur | append: 'navigation, ' %}{% endif %}{% if variables.a_hote == 'oui' and steps.q2_persistance.output.hits.total.value > 0 and steps.q2_persistance.output.aggregations.apres.doc_count == 0 %}{% assign nb_inhab = variables.nb_inhabituel | plus: 0 %}{% if nb_inhab == 0 %}{% assign vide = vide | append: 'persistance après l’alerte, ' %}{% endif %}{% endif %}{% if steps.q1_execution.error or steps.q0_journaux.error %}{% assign en_erreur = en_erreur | append: 'exécution du fichier, ' %}{% elsif steps.q0_journaux.output.hits.total.value == 0 and variables.a_hote == 'oui' %}{% assign non_concluant = non_concluant | append: 'exécution de programmes (la machine n’envoie aucun journal 4688), ' %}{% elsif variables.a_fichier == 'oui' and steps.q1_execution.output.hits.total.value == 0 %}{% assign valeur = 'exécution de ' | append: variables.fichier_nom | append: ' (journaux 4688)' %}{% assign vide = vide | append: valeur | append: ', ' %}{% endif %}{% if steps.q2_persistance.error %}{% assign en_erreur = en_erreur | append: 'persistance, ' %}{% elsif variables.a_hote == 'oui' and steps.q2_persistance.output.hits.total.value == 0 %}{% assign vide = vide | append: 'persistance, ' %}{% endif %}{% if steps.q3_reseau.error %}{% assign en_erreur = en_erreur | append: 'réseau, ' %}{% elsif variables.a_ip == 'non' %}{% assign non_concluant = non_concluant | append: 'réseau (aucune IP dans l’alerte), ' %}{% elsif steps.q3_reseau.output.hits.total.value == 0 %}{% assign non_concluant = non_concluant | append: 'réseau (aucun flux de cette machine dans le FortiGate), ' %}{% elsif variables.a_url == 'oui' and steps.q3_reseau.output.aggregations.vers_domaine.doc_count == 0 %}{% assign vide = vide | append: 'domaine de l’alerte dans les journaux FortiGate, ' %}{% endif %}{% if variables.ip_alerte != blank and steps.q3_reseau.output.hits.total.value > 0 and steps.q3_reseau.output.aggregations.vers_ip.doc_count == 0 %}{% assign valeur = 'contact avec ' | append: variables.ip_alerte %}{% assign vide = vide | append: valeur | append: ', ' %}{% endif %}{% if steps.q4_propagation.error %}{% assign en_erreur = en_erreur | append: 'même fichier ailleurs, ' %}{% elsif variables.a_hash == 'oui' %}{% unless steps.q4_propagation.output.aggregations.postes.buckets[1] %}{% assign vide = vide | append: 'même fichier ailleurs, ' %}{% endunless %}{% endif %}{% if steps.q7_historique_domaine.error %}{% assign en_erreur = en_erreur | append: 'domaine contacté par d’autres machines, ' %}{% elsif variables.a_url == 'oui' and steps.q7_historique_domaine.output.hits.total.value == 0 %}{% assign vide = vide | append: 'domaine contacté par d’autres machines, ' %}{% endif %}{% if steps.q8_extensions_risque.error %}{% assign en_erreur = en_erreur | append: 'programmes lancés depuis Téléchargements ou Temp, ' %}{% endif %}{% if steps.q9_actions.error %}{% assign en_erreur = en_erreur | append: 'autre alerte Defender d’évasion ou d’impact, ' %}{% elsif variables.a_hote == 'oui' and steps.q9_actions.output.hits.total.value == 0 %}{% assign vide = vide | append: 'autre alerte Defender d’évasion ou d’impact, ' %}{% endif %}{% if consts.osquery_actif %}- **osquery** : {% if variables.agent_id != blank %}lancé, résultats rattachés à ce Case{% else %}agent hors ligne ou introuvable{% endif %}

        {% endif %}{% if steps.q10_dns.error %}{% assign en_erreur = en_erreur | append: 'DNS de programmes inhabituels, ' %}{% elsif steps.q10_dns.output.hits.total.value > 0 and steps.q10_dns.output.aggregations.suspects.doc_count == 0 %}{% assign vide = vide | append: 'DNS de programmes inhabituels, ' %}{% endif %}{% if steps.q11_dns_parc.error %}{% assign en_erreur = en_erreur | append: 'demandes DNS vers le domaine ou l’adresse de l’alerte (postes avec agent seulement), ' %}{% elsif steps.q11_dns_parc.output.hits.total.value == 0 %}{% assign vide = vide | append: 'demandes DNS vers le domaine ou l’adresse de l’alerte (postes avec agent seulement), ' %}{% endif %}{% if steps.q12_registre.error %}{% assign en_erreur = en_erreur | append: 'démarrage automatique anormal dans le registre, ' %}{% elsif variables.a_hote == 'oui' and variables.nb_registre == '0' %}{% assign vide = vide | append: 'démarrage automatique anormal dans le registre, ' %}{% endif %}{% if steps.q13_powershell.error %}{% assign en_erreur = en_erreur | append: 'PowerShell suspect, ' %}{% elsif variables.a_hote == 'oui' and steps.q13_powershell.output.hits.total.value == 0 %}{% assign vide = vide | append: 'PowerShell suspect, ' %}{% endif %}{% if variables.a_hote == 'oui' and steps.q10_dns.output.hits.total.value == 0 %}{% assign non_concluant = non_concluant | append: 'DNS du poste (aucun journal DNS), ' %}{% endif %}{% if repondu != blank and neuf == false %}{% assign repondu = '' %}{% endif %}{% if non_recherche != blank or repondu != blank or vide != blank or non_concluant != blank or en_erreur != blank %}| Autres recherches | Détail |
        |---|---|
        {% if repondu != blank and neuf %}| Déjà dit plus haut | {{ repondu | append: '§' | replace: ', §', '' }} |
        {% endif %}{% if vide != blank %}| Rien trouvé | {{ vide | append: '§' | replace: ', §', '' }} |
        {% endif %}{% if non_concluant != blank %}| **Non concluant** | {{ non_concluant | append: '§' | replace: ', §', '' }} |
        {% endif %}{% if non_recherche != blank %}| Non recherché | {{ non_recherche | append: '§' | replace: ', §', '' }} |
        {% endif %}{% if en_erreur != blank %}| **En erreur** | {{ en_erreur | append: '§' | replace: ', §', '' }} |
        {% endif %}{% endif %}

        _Recherche : {{ consts.marge }} avant et après l'alerte. [Requêtes et résultats]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_

        {{ variables.ligne_preuve }}

  # -------------------------------------------------------------------
  # Sortie vers le workflow parent
  # -------------------------------------------------------------------
  - name: marquer_traite
    type: cases.addTags
    if: "variables.deja_fait : non"
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      tags:
        - "kf-malware-{{ inputs.alert_id }}"

  # -------------------------------------------------------------------
  # Collecte sur les postes : le SIEM ne montre pas leur état ACTUEL. Aucun nom n'est écrit en dur :
  #   - les machines citées par l'alerte Defender ;
  #   - les autres machines où le MÊME fichier (SHA-256) a été signalé ces 30 derniers jours.
  # Une demande par poste, chacune validée par un humain. Le kit n'attend pas les réponses.
  # -------------------------------------------------------------------
  - name: collecte_postes
    type: data.set
    with:
      col_principal: "{{ variables.machine | default: variables.hote_court | split: '.' | first | downcase | strip }}"
      col_fichier: >-
        {%- assign chemin_fichier = '' -%}{%- for doc in steps.q2_persistance.output.hits.hits -%}{%- assign donnees_evt = doc._source.winlog.event_data -%}{%- assign commande = donnees_evt.ImagePath | default: donnees_evt.ServiceFileName -%}{%- if commande == blank and donnees_evt.TaskContent != blank -%}{%- assign commande = donnees_evt.TaskContent | split: '<Command>' | slice: 1, 1 | join: '' | split: '</Command>' | first -%}{%- endif -%}{%- assign commande = commande | replace: '"', '' | strip -%}{%- assign en_minuscules = commande | downcase -%}{%- assign deb = commande | slice: 1, 2 -%}{%- if chemin_fichier == '' and deb == ':\\' and en_minuscules contains '.exe' -%}{%- if en_minuscules contains '\\users\\' or en_minuscules contains '\\temp\\' -%}{%- assign chemin_fichier = commande | split: '.exe' | first | append: '.exe' -%}{%- endif -%}{%- endif -%}{%- endfor -%}{%- if chemin_fichier == '' -%}{%- assign chemin_fichier = variables.fichier_chemin -%}{%- endif -%}{%- unless chemin_fichier contains '*' or chemin_fichier contains '?' -%}{{- chemin_fichier | strip -}}{%- endunless -%}
      # le début de l'attaque fixe la période à relire, avec un jour de marge (1 à 30 jours)
      col_jours: "{% assign debut_s = variables.debut | date: '%s' | plus: 0 %}{% assign maintenant_s = 'now' | date: '%s' | plus: 0 %}{% assign jours = maintenant_s | minus: debut_s | divided_by: 86400 | floor | plus: 2 %}{% if debut_s == 0 %}14{% elsif jours < 1 %}1{% elsif jours > 30 %}30{% else %}{{ jours }}{% endif %}"

  # « nom~raison », séparés par ¦ ; le nom court évite de compter deux fois pc1 et pc1.siem.loc
  - name: collecte_liste
    type: data.set
    with:
      col_lignes: ""
      col_trouves: >-
        {%- assign vus = '¦' -%}{%- assign liste = '' -%}
        {%- if variables.col_principal != blank -%}{%- assign liste = variables.col_principal | append: "~cité par l'alerte" -%}{%- assign vus = vus | append: variables.col_principal | append: '¦' -%}{%- endif -%}
        {%- for element in steps.lire_alerte.output.hits.hits[0]._source.m365_defender.incident.alert.evidence -%}{%- assign machine = element.device_dns_name | default: element.deviceDnsName | default: element.host_name | default: element.hostName -%}{%- if machine != blank -%}{%- assign machine = machine | split: '.' | first | downcase | strip -%}{%- assign cle = '¦' | append: machine | append: '¦' -%}{%- unless vus contains cle -%}{%- assign vus = vus | append: machine | append: '¦' -%}{%- assign liste = liste | append: '¦' | append: machine | append: "~cité par l'alerte" -%}{%- endunless -%}{%- endif -%}{%- endfor -%}
        {%- for groupe in steps.q4_propagation.output.aggregations.postes.buckets -%}{%- assign poste = groupe.noms.buckets[0].key -%}{%- if poste != blank -%}{%- assign poste = poste | split: '.' | first | downcase | strip -%}{%- assign cle = '¦' | append: poste | append: '¦' -%}{%- unless vus contains cle -%}{%- assign vus = vus | append: poste | append: '¦' -%}{%- assign liste = liste | append: '¦' | append: poste | append: '~même fichier signalé' -%}{%- endunless -%}{%- endif -%}{%- endfor -%}
        {{- liste -}}

  - name: collecte_tableau
    type: data.set
    with:
      col_postes: "${{ variables.col_trouves | split: '¦' | compact | slice: 0, 5 }}"
      col_total: "{% assign liste = variables.col_trouves | split: '¦' %}{% assign nombre = 0 %}{% for element_l in liste %}{% if element_l != blank %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"

  - name: collecte_case
    type: kibana.request
    if: "variables.deja_fait : non"
    on-failure:
      continue: true
    with:
      method: GET
      path: "/api/cases/{{ inputs.case_id }}"

  - name: collecte_permise
    type: data.set
    with:
      col_permise: >-
        {%- assign niveau_net = variables.niveau | strip -%}{%- assign verdict_net = variables.verdict_socle | strip -%}
        {%- if consts.collecte_demande != true or variables.deja_fait != 'non' or variables.col_trouves == blank or verdict_net == 'faux_positif_probable' or steps.collecte_case.error -%}non{%- elsif niveau_net != 'critique' and niveau_net != 'suspect' -%}non{%- else -%}oui{%- endif -%}

  - name: collecte_par_poste
    type: foreach
    if: "variables.col_permise : oui"
    foreach: "${{ variables.col_postes }}"
    on-failure:
      continue: true
    steps:
      - name: col_poste_courant
        type: data.set
        with:
          col_poste: "{{ foreach.item | split: '~' | first }}"
          col_raison: "{{ foreach.item | split: '~' | last }}"
          col_fic: >-
            {%- assign poste = foreach.item | split: '~' | first -%}{%- if poste == variables.col_principal -%}{%- assign chemin_fichier = variables.col_fichier | strip -%}{%- else -%}{%- assign chemin_fichier = variables.fichier_chemin | strip -%}{%- endif -%}{%- unless chemin_fichier contains '*' or chemin_fichier contains '?' -%}{{- chemin_fichier -}}{%- endunless -%}

      # jamais deux demandes pour le même poste et le même Case, sauf si un fichier suspect s'ajoute ; jamais un poste exclu
      - name: col_besoin_poste
        type: data.set
        with:
          col_besoin: >-
            {%- assign tags = '¦' -%}{%- for etiquette in steps.collecte_case.output.tags -%}{%- assign tags = tags | append: etiquette | append: '¦' -%}{%- endfor -%}
            {%- assign marque = '¦kf-collecte-malware-' | append: variables.col_poste | append: '¦' -%}{%- assign marque_fichier = '¦kf-collecte-malware-' | append: variables.col_poste | append: '-fichier¦' -%}
            {%- assign exclu = false -%}{%- assign exclus = consts.postes_exclus | split: ',' -%}{%- for exclu_2 in exclus -%}{%- assign nom_net = exclu_2 | strip | downcase -%}{%- if nom_net == variables.col_poste -%}{%- assign exclu = true -%}{%- endif -%}{%- endfor -%}
            {%- if exclu -%}exclu{%- elsif tags contains marque_fichier -%}deja{%- elsif tags contains marque and variables.col_fic == blank -%}deja{%- else -%}oui{%- endif -%}

      - name: col_agent
        type: kibana.request
        if: "variables.col_besoin : oui"
        on-failure:
          continue: true
        with:
          method: GET
          path: /api/fleet/agents
          query:
            perPage: 5
            kuery: 'local_metadata.host.hostname : "{{ variables.col_poste }}"'

      - name: col_etat_agent
        type: data.set
        with:
          col_liste: "kf-collecte-malware-{{ variables.col_poste }}{% if variables.col_fic != blank %},kf-collecte-malware-{{ variables.col_poste }}-fichier{% endif %}"
          col_pret: "{% assign ok = 'non' %}{% if variables.col_besoin == 'oui' %}{% for agent in steps.col_agent.output.items %}{% if agent.status == 'online' %}{% assign systeme = agent.local_metadata.os.family | append: ' ' | append: agent.local_metadata.os.platform | downcase %}{% if systeme contains 'windows' %}{% assign ok = 'oui' %}{% elsif ok != 'oui' and systeme contains 'darwin' %}{% assign ok = 'systeme' %}{% elsif ok != 'oui' %}{% assign ok = 'linux' %}{% endif %}{% endif %}{% endfor %}{% endif %}{{ ok }}"

      - name: col_demande
        type: workflow.executeAsync
        if: "variables.col_pret : oui"
        on-failure:
          continue: true
        with:
          workflow-id: collecte-malware
          inputs:
            case_id: "{{ inputs.case_id }}"
            hote: "{{ variables.col_poste }}"
            fichier: "{{ variables.col_fic }}"
            jours: "{{ variables.col_jours }}"
            motif: "Malware : comment ce programme est-il arrivé sur le poste, a-t-il été exécuté et qu'est-ce qui le relance ? Poste {{ variables.col_raison }}. Gravité : {{ variables.niveau | strip }}."

      # Linux : la collecte légère sait lire les deux systèmes
      - name: col_demande_linux
        type: workflow.executeAsync
        if: "variables.col_pret : linux"
        on-failure:
          continue: true
        with:
          workflow-id: collecte-legere
          inputs:
            case_id: "{{ inputs.case_id }}"
            hote: "{{ variables.col_poste }}"
            fichier: "{{ variables.col_fic }}"
            motif: "Malware : comment ce programme est-il arrivé sur le poste, a-t-il été exécuté et qu'est-ce qui le relance ? Machine {{ variables.col_raison }}. Gravité : {{ variables.niveau | strip }}."

      - name: col_resultat
        type: data.set
        with:
          col_tags: "${{ variables.col_liste | split: ',' }}"
          col_lancee: "{% if variables.col_pret == 'oui' and steps.col_demande.output.executionId != blank and steps.col_demande.error == blank %}oui{% elsif variables.col_pret == 'linux' and steps.col_demande_linux.output.executionId != blank and steps.col_demande_linux.error == blank %}oui{% else %}non{% endif %}"
          col_lien: "{% if variables.col_pret == 'linux' %}{{ steps.col_demande_linux.output.workflowId }}?executionId={{ steps.col_demande_linux.output.executionId }}{% else %}{{ steps.col_demande.output.workflowId }}?executionId={{ steps.col_demande.output.executionId }}{% endif %}"

      - name: col_etiquettes
        type: cases.addTags
        if: "variables.col_lancee : oui"
        on-failure:
          continue: true
        with:
          case_id: "{{ inputs.case_id }}"
          tags: "${{ variables.col_tags }}"

      - name: col_ligne
        type: data.set
        with:
          col_lignes: |-
            {{ variables.col_lignes }}{% if variables.col_besoin != 'deja' %}
            | `{{ variables.col_poste | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` | {{ variables.col_raison }} | {% if variables.col_fic != blank %}`{{ variables.col_fic | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`{% else %}-{% endif %} | {% if variables.col_lancee == 'oui' %}**[Accepter ou refuser]({{ kibanaUrl }}/app/workflows/{{ variables.col_lien }}&tab=executions)**{% elsif variables.col_besoin == 'exclu' %}interdite sur cette machine{% elsif variables.col_pret == 'systeme' %}à faire à la main : système non géré{% elsif variables.col_pret == 'non' %}impossible : aucun agent Elastic en ligne{% else %}**la demande n'est pas partie**{% endif %} |{% endif %}

  - name: collecte_flag
    type: data.set
    with:
      col_a_dire: "{% assign liste = variables.col_lignes | strip %}{% if liste != blank %}oui{% else %}non{% endif %}"

  - name: collecte_annonce
    type: cases.addComment
    if: "variables.col_a_dire : oui"
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      comment: |
        ## Collecte sur les postes concernés : {% if variables.col_lignes contains 'Accepter ou refuser' %}**votre accord est demandé**{% else %}aucune demande possible{% endif %}
        | Poste | Pourquoi lui | Fichier recherché | Décision |
        |---|---|---|---|
        {{ variables.col_lignes | strip }}

        Période relue : {{ variables.col_jours }} jours.{% assign total = variables.col_total | plus: 0 %}{% if total > 5 %} **{{ total }} postes trouvés, seuls les 5 premiers sont traités ici.**{% endif %}

  - name: sortie
    type: workflow.output
    with:
      niveau: "{{ variables.niveau }}"
      resume: "{{ variables.constat }}"
      decision: "{{ variables.decision }}"
      machine: "{{ variables.machine }}"
