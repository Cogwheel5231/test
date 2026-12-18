name: Investigation_Automatique_Incident_poc
description: Lecture de l'incident Defender, Case, aiguillage vers les kits, enrichissement et synthèse
enabled: true
tags: [forensic, identification, defender]

consts:
  defender_incident: "logs-m365_defender.incident-*"
  index_forti: "logs-fortinet_fortigate.log-*"
  index_cisco: "logs-cisco_ise.log-*"
  index_endpoint: "logs-system.security-*"
  index_serveur: "logs-windows.forwarded-*"
  index_system: "logs-system.system-*"
  index_entra: "logs-entityanalytics_entra_id.entity-*"
  heure: "now-720h"
  marge: "24h"
  finmail: "@siem.loc"
  fermer_si_resolu: false
  index_poste: "endpoint.events.process~logs-endpoint.events.process-*¦endpoint.events.network~logs-endpoint.events.network-*¦endpoint.events.file~logs-endpoint.events.file-*¦endpoint.events.registry~logs-endpoint.events.registry-*¦windows.sysmon_operational~logs-windows.sysmon_operational-*¦windows.powershell~logs-windows.powershell*-*¦entityanalytics_entra_id.entity~logs-entityanalytics_entra_id.entity-*¦m365_defender.vulnerability~logs-m365_defender.vulnerability-*"
  preuve_max: 500

settings:
  timeout: 30m
  concurrency:
    key: "investigation-{{ event.alerts[0].m365_defender.incident.alert.incident_id | default: event.rule.name }}"
    strategy: queue
    max: 1

triggers:
  - type: alert

steps:
  - name: alerte_recue
    type: data.set
    with:
      recu_incident: "{{ event.alerts[0].m365_defender.incident.alert.incident_id }}"
      recu_alerte: "{{ event.alerts[0].m365_defender.incident.alert.id }}"

  - name: identifier_incident
    type: elasticsearch.search
    with:
      index: "{{ consts.defender_incident }}"
      size: 1
      sort:
        - _score: { order: desc }
        - "@timestamp": { order: desc }
      query:
        bool:
          filter:
            - range: { "@timestamp": { gte: "{{ consts.heure }}" } }
          should:
            - term: { m365_defender.incident.alert.incident_id: "{{ variables.recu_incident }}" }
            - term: { m365_defender.incident.alert.id: "{{ variables.recu_alerte }}" }
            - term: { m365_defender.incident.alert.title: "{% if variables.recu_incident == blank and variables.recu_alerte == blank %}{{ event.rule.name }}{% else %}-pas-de-recherche-par-titre-{% endif %}" }
          minimum_should_match: 1

  - name: read_defender
    type: elasticsearch.search
    with:
      index: "{{ consts.defender_incident }}"
      size: 100
      collapse:
        field: "m365_defender.incident.alert.id"
      sort:
        - "@timestamp": { order: desc }
      query:
        bool:
          filter:
            - range: { "@timestamp": { gte: "{{ consts.heure }}" } }
            - term: { m365_defender.incident.alert.incident_id: "{{ steps.identifier_incident.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}" }

  - name: verdict_socle
    type: data.set
    with:
      verdict: >-
        {% assign incident = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident %}{% assign classement = incident.classification | default: 'unknown' %}{% if classement == 'truePositive' %}reel{% elsif classement == 'falsePositive' %}faux_positif_probable{% else %}a_verifier{% endif %}
      identifie_par: "{% assign trouve = steps.identifier_incident.output.hits.hits[0]._source.m365_defender.incident.alert %}{% assign id_incident = trouve.incident_id | append: '' %}{% assign id_alerte = trouve.id | append: '' %}{% if trouve == blank %}aucun{% elsif variables.recu_incident != blank and id_incident == variables.recu_incident %}incident{% elsif variables.recu_alerte != blank and id_alerte == variables.recu_alerte %}alerte{% else %}titre{% endif %}"
      signal_classification: "{{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.classification | default: 'unknown' }}"
      signal_statut: "{{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.status | default: 'inconnu' }}"
      signal_severite: "{{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.severity | default: 'inconnue' }}"

  - name: has_incident
    type: if
    condition: "steps.read_defender.output.hits.total.value > 0"
    else:
      - name: log_pas_incident
        type: console
        with:
          message: "Aucun incident Defender pour '{{ event.rule.name }}' depuis {{ consts.heure }} : pas de case."
    steps:

      - name: trouver_case
        type: cases.findCases
        with:
          owner: "securitySolution"
          tags: "defender-incident-{{ steps.identifier_incident.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}"
          perPage: 1

      - name: nouveau_case
        type: if
        condition: "steps.trouver_case.output.total : 0"
        steps:
          - name: create_a_case
            type: cases.createCase
            with:
              title: "{% assign incident = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident %}MDE #{{ incident.alert.incident_id }} - {{ incident.display_name }}"
              description: |
                **Analyse automatique en cours** depuis le {{ now | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }}. Ce texte est remplacé par la conclusion à la fin.
                S'il reste affiché plus de 15 minutes, l'analyse n'a pas abouti : [voir l'exécution]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions).
              owner: securitySolution
              tags:
                - Automatic
                - "defender-incident-{{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}"

      - name: case_cible
        type: data.set
        with:
          alerte_titre: "-"
          alerte_id: "-"
          preuves: ""
          echecs: ""
          bilan_kits: ""
          nouvelle_alerte: "non"
          obs_vus: "¦{% for observable in steps.trouver_case.output.cases[0].observables %}{{ observable.value }}¦{% endfor %}"
          case_id: "{{ steps.create_a_case.output.case.id | default: steps.trouver_case.output.cases[0].id }}"

      - name: attacher_alerte
        type: cases.addAlerts
        on-failure:
          continue: true
        with:
          case_id: "{{ variables.case_id }}"
          alerts:
            - alertId: "{{ event.alerts[0]._id }}"
              index: "{{ event.alerts[0]._index }}"
              rule:
                id: "{{ event.rule.id }}"
                name: "{{ event.rule.name }}"

      - name: lire_kits
        type: kibana.request
        on-failure:
          continue: true
        with:
          method: GET
          path: /api/workflows
          query:
            size: 100

      - name: etat_kits
        type: data.set
        with:
          kits_actifs: "${{ steps.lire_kits.output.results | where: 'enabled', true | map: 'id' }}"

      - name: fenetre
        type: data.set
        with:
          ip_poste: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign ip_2 = element.lastIpAddress | default: element.last_ip_address -%}{%- if resultat == '' and ip_2 != blank -%}{%- assign resultat = ip_2 -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat -}}
          a_ip: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign ip_2 = element.lastIpAddress | default: element.last_ip_address -%}{%- if resultat == '' and ip_2 != blank -%}{%- assign resultat = ip_2 -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{%- if resultat != '' -%}oui{%- else -%}non{%- endif -%}
          hote: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign machine = element.hostName | default: element.host_name | default: element.device_dns_name -%}{%- if resultat == '' and machine != blank -%}{%- assign resultat = machine -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat | downcase -}}
          a_hote: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign machine = element.hostName | default: element.host_name | default: element.device_dns_name -%}{%- if resultat == '' and machine != blank -%}{%- assign resultat = machine -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{%- if resultat != '' -%}oui{%- else -%}non{%- endif -%}
          sam: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign compte = element.user_account.account_name -%}{%- if resultat == '' and compte != blank -%}{%- assign resultat = compte -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat -}}
          upn: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign upn = element.user_account.user_principal_name -%}{%- if resultat == '' and upn != blank -%}{%- assign resultat = upn -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat -}}
          machines: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign machine = element.hostName | default: element.host_name | default: element.device_dns_name | downcase -%}{%- if machine != blank -%}{%- assign resultat = resultat | append: machine | append: '¦' -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat | split: '¦' | uniq | join: ', ' -}}
          comptes: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign compte = element.user_account.account_name | downcase -%}{%- if compte != blank -%}{%- assign resultat = resultat | append: compte | append: '¦' -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat | split: '¦' | uniq | join: ', ' -}}
          debut: "{{ steps.read_defender.output.hits.hits | map: '_source' | map: 'm365_defender' | map: 'incident' | map: 'alert' | map: 'first_activity_datetime' | compact | sort | first | default: steps.read_defender.output.hits.hits[0]._source['@timestamp'] | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }}"
          debut_iso: "{{ steps.read_defender.output.hits.hits | map: '_source' | map: 'm365_defender' | map: 'incident' | map: 'alert' | map: 'first_activity_datetime' | compact | sort | first | default: steps.read_defender.output.hits.hits[0]._source['@timestamp'] }}"
          fin: "{{ steps.read_defender.output.hits.hits | map: '_source' | map: 'm365_defender' | map: 'incident' | map: 'alert' | map: 'last_activity_datetime' | compact | sort | last | default: steps.read_defender.output.hits.hits[0]._source['@timestamp'] | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }}"
          fin_iso: "{{ steps.read_defender.output.hits.hits | map: '_source' | map: 'm365_defender' | map: 'incident' | map: 'alert' | map: 'last_activity_datetime' | compact | sort | last | default: steps.read_defender.output.hits.hits[0]._source['@timestamp'] }}"

      - name: nommer_preuve
        type: data.set
        with:
          ips: "{% assign resultat = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% for element in doc._source.m365_defender.incident.alert.evidence %}{% assign ip_2 = element.lastIpAddress | default: element.last_ip_address %}{% if ip_2 != blank %}{% assign resultat = resultat | append: ip_2 | append: ',' %}{% endif %}{% endfor %}{% endfor %}{{ resultat | split: ',' | uniq | join: ',' }}"
          domaines: "{% assign resultat = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% for element in doc._source.m365_defender.incident.alert.evidence %}{% assign url = element.url | append: ' ' %}{% for adresse_web in element.urls %}{% assign url = url | append: adresse_web | append: ' ' %}{% endfor %}{% assign url = url | split: ' ' %}{% for adresse_web in url %}{% assign domaine = adresse_web | split: '://' | last | split: '/' | first | split: ':' | first | downcase %}{% if domaine contains '.' %}{% assign resultat = resultat | append: domaine | append: ',' %}{% endif %}{% endfor %}{% endfor %}{% endfor %}{{ resultat | split: ',' | uniq | join: ',' }}"
          empreintes: "{% assign resultat = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% if doc._source.file.hash.sha256 != blank %}{% assign resultat = resultat | append: doc._source.file.hash.sha256 | append: ',' %}{% endif %}{% endfor %}{{ resultat | split: ',' | uniq | join: ',' }}"
          nom_preuve: "{% assign incident = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident %}{{ 'MDE-' | append: incident.alert.incident_id | append: '_' | append: incident.display_name | replace: ' - ', '-' | replace: ' & ', '-' | replace: ' ', '-' | replace: \"'\", '-' | replace: '(', '' | replace: ')', '' | strip_newlines }}"

      - name: cibles
        type: data.set
        with:
          postes_ip: >-
            {%- assign vus = '¦' -%}{%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign machine = element.hostName | default: element.host_name | default: element.device_dns_name | default: element.deviceDnsName -%}{%- if machine != blank -%}{%- assign machine = machine | split: '.' | first | downcase | strip -%}{%- assign cle = '¦' | append: machine | append: '¦' -%}{%- unless vus contains cle -%}{%- assign vus = vus | append: machine | append: '¦' -%}{%- assign ips = ',' -%}{%- for doc_2 in steps.read_defender.output.hits.hits -%}{%- for element_2 in doc_2._source.m365_defender.incident.alert.evidence -%}{%- assign machine_2 = element_2.hostName | default: element_2.host_name | default: element_2.device_dns_name | default: element_2.deviceDnsName | split: '.' | first | downcase | strip -%}{%- if machine_2 == machine -%}{%- assign ip_2 = element_2.lastIpAddress | default: element_2.last_ip_address -%}{%- if ip_2 != blank -%}{%- assign ip_cle = ',' | append: ip_2 | append: ',' -%}{%- unless ips contains ip_cle -%}{%- assign ips = ips | append: ip_2 | append: ',' -%}{%- endunless -%}{%- endif -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{%- assign resultat = resultat | append: machine | append: '~' | append: ips | append: '¦' -%}{%- endunless -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat -}}
          comptes_txt: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign compte = element.user_account.account_name | default: element.userAccount.accountName -%}{%- if compte != blank -%}{%- assign valeur_b = compte | downcase -%}{%- assign resultat = resultat | append: compte | append: '¦' | append: valeur_b | append: '¦' -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat -}}
          upns_txt: >-
            {%- assign resultat = '' -%}{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign upn = element.user_account.user_principal_name | default: element.userAccount.userPrincipalName -%}{%- if upn != blank -%}{%- assign valeur_b = upn | downcase -%}{%- assign resultat = resultat | append: upn | append: '¦' | append: valeur_b | append: '¦' -%}{%- endif -%}{%- endfor -%}{%- endfor -%}{{- resultat -}}

      - name: cibles_recherche
        type: data.set
        with:
          postes_motif: >-
            {%- assign resultat = '' -%}{%- assign liste = variables.postes_ip | split: '¦' -%}{%- for element_l in liste limit: 30 -%}{%- assign nombre = element_l | split: '~' | first | remove: '(' | remove: ')' | remove: '|' | remove: '*' | remove: '+' | remove: '?' | remove: '[' | remove: ']' | remove: '{' | remove: '}' | remove: '"' | remove: '#' | remove: '@' | remove: '&' | remove: '<' | remove: '>' | remove: '~' -%}{%- if nombre != blank -%}{%- if resultat != '' -%}{%- assign resultat = resultat | append: '|' -%}{%- endif -%}{%- assign resultat = resultat | append: nombre -%}{%- endif -%}{%- endfor -%}{%- if resultat == '' -%}aucun-poste-connu{%- else -%}({{- resultat -}})([.].*)?{%- endif -%}
          postes_kuery: >-
            {%- assign resultat = '' -%}{%- assign liste = variables.postes_ip | split: '¦' -%}{%- for element_l in liste limit: 30 -%}{%- assign nombre = element_l | split: '~' | first | remove: '"' | remove: '\\' -%}{%- if nombre != blank -%}{%- assign marque = nombre | upcase -%}{%- if resultat != '' -%}{%- assign resultat = resultat | append: ' or ' -%}{%- endif -%}{%- assign resultat = resultat | append: '"' | append: nombre | append: '" or "' | append: marque | append: '"' -%}{%- endif -%}{%- endfor -%}{%- if resultat == '' -%}"aucun-poste-connu"{%- else -%}{{- resultat -}}{%- endif -%}
          comptes_liste: "${{ variables.comptes_txt | split: '¦' | compact | uniq }}"
          upns_liste: "${{ variables.upns_txt | split: '¦' | compact | uniq }}"
          ips_liste: "${{ variables.ips | split: ',' | compact | uniq }}"

      # Toutes les alertes en un seul passage
      - name: alertes_vues
        type: data.set
        with:
          tags_vus: "¦{{ steps.trouver_case.output.cases[0].tags | join: '¦' }}¦"

      - name: trier_alertes
        type: data.set
        with:
          nouvelle_alerte: "{% assign rep = 'non' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign rep = 'oui' %}{% endunless %}{% endfor %}{{ rep }}"
          alerte_compte: "{% assign choix = '' %}{% assign secours = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign techs = doc._source.threat.technique.subtechnique.id | join: '¦' | split: '¦' %}{% assign ok = false %}{% for tech in techs %}{% assign base = tech | split: '.' | first | prepend: '¦' | append: '¦' %}{% assign exact = tech | prepend: '¦' | append: '¦' %}{% if '¦T1078¦T1110¦T1098¦T1557¦' contains base or '¦T1528¦T1539¦T1550.001¦T1550.004¦T1556.006¦' contains exact %}{% assign ok = true %}{% endif %}{% endfor %}{% if ok %}{% if secours == '' %}{% assign secours = doc._source.m365_defender.incident.alert.id %}{% endif %}{% if choix == '' and doc._source.file.hash.sha256 != blank %}{% assign choix = doc._source.m365_defender.incident.alert.id %}{% endif %}{% endif %}{% endunless %}{% endfor %}{% if choix == '' %}{{ secours }}{% else %}{{ choix }}{% endif %}"
          alerte_malware: "{% assign choix = '' %}{% assign secours = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign techs = doc._source.threat.technique.subtechnique.id | join: '¦' | split: '¦' %}{% assign ok = false %}{% for tech in techs %}{% assign base = tech | split: '.' | first | prepend: '¦' | append: '¦' %}{% assign exact = tech | prepend: '¦' | append: '¦' %}{% if '¦T1059¦T1218¦T1053¦T1543¦T1547¦T1071¦T1573¦' contains base or '¦T1105¦T1204¦T1204.002¦T1204.003¦T1204.004¦T1486¦' contains exact %}{% assign ok = true %}{% endif %}{% endfor %}{% if ok %}{% if secours == '' %}{% assign secours = doc._source.m365_defender.incident.alert.id %}{% endif %}{% if choix == '' and doc._source.file.hash.sha256 != blank %}{% assign choix = doc._source.m365_defender.incident.alert.id %}{% endif %}{% endif %}{% endunless %}{% endfor %}{% if choix == '' %}{{ secours }}{% else %}{{ choix }}{% endif %}"
          alerte_exfiltration: "{% assign choix = '' %}{% assign secours = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign techs = doc._source.threat.technique.subtechnique.id | join: '¦' | split: '¦' %}{% assign ok = false %}{% for tech in techs %}{% assign base = tech | split: '.' | first | prepend: '¦' | append: '¦' %}{% assign exact = tech | prepend: '¦' | append: '¦' %}{% if '¦T1020¦T1567¦' contains base or '¦T1041¦' contains exact %}{% assign ok = true %}{% endif %}{% endfor %}{% if ok %}{% if secours == '' %}{% assign secours = doc._source.m365_defender.incident.alert.id %}{% endif %}{% if choix == '' and doc._source.file.hash.sha256 != blank %}{% assign choix = doc._source.m365_defender.incident.alert.id %}{% endif %}{% endif %}{% endunless %}{% endfor %}{% if choix == '' %}{{ secours }}{% else %}{{ choix }}{% endif %}"
          alerte_c2: "{% assign choix = '' %}{% assign secours = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign techs = doc._source.threat.technique.subtechnique.id | join: '¦' | split: '¦' %}{% assign ok = false %}{% for tech in techs %}{% assign base = tech | split: '.' | first | prepend: '¦' | append: '¦' %}{% assign exact = tech | prepend: '¦' | append: '¦' %}{% if '¦T1071¦T1573¦T1090¦' contains base or '¦T1095¦T1219¦T1572¦' contains exact %}{% assign ok = true %}{% endif %}{% endfor %}{% if ok %}{% if secours == '' %}{% assign secours = doc._source.m365_defender.incident.alert.id %}{% endif %}{% if choix == '' and doc._source.file.hash.sha256 != blank %}{% assign choix = doc._source.m365_defender.incident.alert.id %}{% endif %}{% endif %}{% endunless %}{% endfor %}{% if choix == '' %}{{ secours }}{% else %}{{ choix }}{% endif %}"
          alerte_vuln: "{% assign choix = '' %}{% assign secours = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign techs = doc._source.threat.technique.subtechnique.id | join: '¦' | split: '¦' %}{% assign ok = false %}{% for tech in techs %}{% assign base = tech | split: '.' | first | prepend: '¦' | append: '¦' %}{% assign exact = tech | prepend: '¦' | append: '¦' %}{% if '¦' contains base or '¦T1190¦T1210¦T1068¦' contains exact %}{% assign ok = true %}{% endif %}{% endfor %}{% if ok %}{% if secours == '' %}{% assign secours = doc._source.m365_defender.incident.alert.id %}{% endif %}{% if choix == '' and doc._source.file.hash.sha256 != blank %}{% assign choix = doc._source.m365_defender.incident.alert.id %}{% endif %}{% endif %}{% endunless %}{% endfor %}{% if choix == '' %}{{ secours }}{% else %}{{ choix }}{% endif %}"
          alerte_phishing: "{% assign choix = '' %}{% assign secours = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign techs = doc._source.threat.technique.subtechnique.id | join: '¦' | split: '¦' %}{% assign ok = false %}{% for tech in techs %}{% assign base = tech | split: '.' | first | prepend: '¦' | append: '¦' %}{% assign exact = tech | prepend: '¦' | append: '¦' %}{% if '¦T1566¦T1598¦' contains base or '¦T1204.001¦' contains exact %}{% assign ok = true %}{% endif %}{% endfor %}{% if ok %}{% if secours == '' %}{% assign secours = doc._source.m365_defender.incident.alert.id %}{% endif %}{% if choix == '' and doc._source.file.hash.sha256 != blank %}{% assign choix = doc._source.m365_defender.incident.alert.id %}{% endif %}{% endif %}{% endunless %}{% endfor %}{% if choix == '' %}{{ secours }}{% else %}{{ choix }}{% endif %}"

      - name: preparer_case
        type: data.set
        with:
          tags_txt: "{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}defender-alerte-{{ doc._source.m365_defender.incident.alert.id }}¦{% assign techs = doc._source.threat.technique.subtechnique.id | join: '¦' | split: '¦' %}{% if techs[0] != blank %}mitre-{{ techs[0] }}¦{% endif %}{% endunless %}{% endfor %}{% if variables.alerte_compte != blank %}account-compromise¦{% endif %}{% if variables.alerte_malware != blank %}malware¦{% endif %}{% if variables.alerte_exfiltration != blank %}exfiltration¦{% endif %}{% if variables.alerte_c2 != blank %}command-and-control¦{% endif %}{% if variables.alerte_vuln != blank %}vulnerability-exploitation¦{% endif %}{% if variables.alerte_phishing != blank %}phishing¦{% endif %}"
          obs_json: >-
            {%- assign vus = variables.obs_vus -%}{%- assign nb = 0 -%}[{%- for doc in steps.read_defender.output.hits.hits -%}{%- for element in doc._source.m365_defender.incident.alert.evidence -%}{%- assign machine = element.hostName | default: element.host_name | downcase -%}{%- assign ip = element.lastIpAddress | default: element.last_ip_address -%}{%- assign mail = element.user_account.user_principal_name | downcase -%}{%- assign m1 = machine | prepend: '¦' | append: '¦' -%}{%- assign m2 = ip | prepend: '¦' | append: '¦' -%}{%- assign m3 = mail | prepend: '¦' | append: '¦' -%}{%- if nb < 20 and machine != blank -%}{%- unless vus contains m1 -%}{%- if nb > 0 -%},{%- endif -%}{"typeKey":"observable-type-hostname","value":{{ machine | json }},"description":"Machine de l'alerte"}{%- assign nb = nb | plus: 1 -%}{%- assign vus = vus | append: machine | append: '¦' -%}{%- endunless -%}{%- endif -%}{%- if nb < 20 and ip contains '.' -%}{%- unless vus contains m2 -%}{%- if nb > 0 -%},{%- endif -%}{"typeKey":"observable-type-ipv4","value":{{ ip | json }},"description":"IP de la machine"}{%- assign nb = nb | plus: 1 -%}{%- assign vus = vus | append: ip | append: '¦' -%}{%- endunless -%}{%- endif -%}{%- if nb < 20 and mail contains '@' -%}{%- unless vus contains m3 -%}{%- if nb > 0 -%},{%- endif -%}{"typeKey":"observable-type-email","value":{{ mail | json }},"description":"Compte concerné"}{%- assign nb = nb | plus: 1 -%}{%- assign vus = vus | append: mail | append: '¦' -%}{%- endunless -%}{%- endif -%}{%- endfor -%}{%- endfor -%}]
          ioc_ips: "{% assign l = '' %}{% for doc in steps.read_defender.output.hits.hits %}{% assign l = l | append: ',' %}{% assign src = doc._source.source.ip | join: ',' %}{% assign l = l | append: src | append: ',' %}{% for element in doc._source.m365_defender.incident.alert.evidence %}{% assign l = l | append: element.ip_address | append: ',' %}{% endfor %}{% endfor %}{% assign l = l | split: ',' | uniq %}{% assign postes = variables.ips | prepend: ',' | append: ',' %}{% for ip in l %}{% assign m = ip | prepend: ',' | append: ',' %}{% if ip != blank %}{% unless postes contains m %}{{ ip }},{% endunless %}{% endif %}{% endfor %}"

      - name: alertes_nouvelles
        type: if
        condition: "variables.nouvelle_alerte : oui"
        steps:

          - name: observables_nouveaux
            type: data.set
            with:
              a_obs: "{% if variables.obs_json contains 'typeKey' %}oui{% else %}non{% endif %}"

          # Un seul commentaire pour toutes les nouvelles alertes
          - name: commenter_alertes
            type: cases.addComment
            on-failure:
              fallback:
                - name: commenter_alertes_court
                  type: cases.addComment
                  with:
                    case_id: "{{ variables.case_id }}"
                    comment: |
                      ## Alertes (détail refusé par Kibana, sans doute trop long)
                      {% for doc in steps.read_defender.output.hits.hits limit: 50 %}- {{ doc._source.m365_defender.incident.alert.title }} ({{ doc._source.m365_defender.incident.alert.severity }})
                      {% endfor %}
              continue: true
            with:
              case_id: "{{ variables.case_id }}"
              comment: |
                {% assign nb_alertes = 0 %}{% for doc in steps.read_defender.output.hits.hits %}{% assign marque = '¦defender-alerte-' | append: doc._source.m365_defender.incident.alert.id | append: '¦' %}{% unless variables.tags_vus contains marque %}{% assign nb_alertes = nb_alertes | plus: 1 %}{% if nb_alertes <= 8 %}
                {% assign alerte = doc._source.m365_defender.incident.alert %}{% assign source = doc._source %}## Alerte : {{ alerte.title }}
                Sévérité {{ alerte.severity | default: source.m365_defender.incident.severity }} - le {{ alerte.first_activity_datetime | default: source['@timestamp'] | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }}{% if alerte.incident_web_url.original != blank %} - [ouvrir dans Defender]({{ alerte.incident_web_url.original }}){% endif %}

                {% assign vus = '¦' %}{% capture lm %}{% for element in alerte.evidence %}{% assign machine = element.hostName | default: element.host_name | default: element.device_dns_name %}{% assign marque = '¦' | append: machine | append: '¦' %}{% if machine != blank %}{% unless vus contains marque %}{% assign vus = vus | append: machine | append: '¦' %}| {{ machine }} | {{ element.lastIpAddress | default: element.last_ip_address | default: '-' }} | {{ element.lastExternalIpAddress | default: element.last_external_ip_address | default: '-' }} | {{ element.os_platform | default: source.host.os.name | default: '-' }} {{ element.version | default: source.host.os.version }} | {{ element.dnsDomain | default: element.dns_domain | default: '-' }} | {{ element.rbac_group.name | default: '-' }} | {{ element.tags | join: ', ' | default: '-' }} | {{ element.health_status | default: '-' }} / {{ element.onboarding_status | default: '-' }} | {{ element.first_seen_datetime | date: '%d/%m/%Y', 'Europe/Brussels' | default: '-' }} | {{ element.mde_device_id | default: '-' }} |
                {% endunless %}{% endif %}{% endfor %}{% endcapture %}{% assign vus = '¦' %}{% capture lc %}{% for element in alerte.evidence %}{% assign compte = element.user_account.account_name %}{% assign marque = '¦' | append: compte | append: '¦' %}{% if compte != blank %}{% unless vus contains marque %}{% assign vus = vus | append: compte | append: '¦' %}| {{ compte }} | {{ element.user_account.display_name | default: element.display_name | default: '-' }} | {% assign valeur = '-' %}{% for element_2 in alerte.evidence %}{% if element_2.user_account.account_name == compte and element_2.user_account.user_principal_name != blank %}{% assign valeur = element_2.user_account.user_principal_name %}{% break %}{% endif %}{% endfor %}{{ valeur }} | {{ element.user_account.domain_name | default: '-' }} | {{ element.user_account.user_sid | default: '-' }} |
                {% endunless %}{% endif %}{% endfor %}{% endcapture %}### Machines
                {% if lm != blank %}| Machine | IP | IP externe | Système | Domaine | Groupe | Tags | Agent Defender | Vue depuis | ID Defender |
                |---|---|---|---|---|---|---|---|---|---|
                {{ lm | strip }}{% else %}Aucune machine dans l'alerte.{% endif %}

                ### Comptes
                {% if lc != blank %}| Compte | Nom | Mail | Domaine | SID |
                |---|---|---|---|---|
                {{ lc | strip }}{% else %}Aucun compte dans l'alerte.{% endif %}

                ### Autres éléments
                | Élément | Valeur |
                |---|---|
                | Alerte Defender | `{{ alerte.id }}` - statut {{ source.m365_defender.incident.status | default: '-' }} |
                {% assign adresses = '' %}{% for compte_vu in source.related.user %}{% if compte_vu contains '@' %}{% assign vu = false %}{% for element in alerte.evidence %}{% if element.user_account.user_principal_name == compte_vu %}{% assign vu = true %}{% endif %}{% endfor %}{% unless vu %}{% assign adresses = adresses | append: compte_vu | append: '¦' %}{% endunless %}{% endif %}{% endfor %}{% assign adresses = adresses | split: '¦' | uniq | join: ', ' %}{% if adresses != blank %}| Autres adresses citées | {{ adresses }} |
                {% endif %}{% if source.file.name %}| Fichier | `{{ source.file.path | default: source.file.name | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` |
                {% if source.file.hash.sha256 %}| SHA-256 | `{{ source.file.hash.sha256 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` |
                {% elsif source.file.hash.sha1 %}| SHA-1 | `{{ source.file.hash.sha1 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` |
                {% endif %}{% endif %}{% for element in alerte.evidence %}{% if element.process.command_line != blank %}| Processus | `{{ element.process.command_line | truncate: 400 | strip_newlines | replace: '|', '│' | replace: '`', "'" }}`{% if element.parent_process.image_file.name != blank %} (lancé par {{ element.parent_process.image_file.name }}){% endif %} |
                {% endif %}{% endfor %}{% assign liste_u = '' %}{% for element in alerte.evidence %}{% if element.url != blank %}{% assign liste_u = liste_u | append: element.url | append: '¦' %}{% endif %}{% for adresse_web in element.urls %}{% assign liste_u = liste_u | append: adresse_web | append: '¦' %}{% endfor %}{% endfor %}{% assign liste_u = liste_u | split: '¦' | uniq %}{% for adresse_web in liste_u %}{% if adresse_web != blank %}| URL | `{{ adresse_web | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` |
                {% endif %}{% endfor %}{% assign liste_u = '' %}{% for element in alerte.evidence %}{% if element.p1_sender.domain_name != blank %}{% assign liste_u = liste_u | append: element.p1_sender.domain_name | append: '¦' %}{% endif %}{% for domaine_2 in element.p1_sender.domain_names %}{% assign liste_u = liste_u | append: domaine_2 | append: '¦' %}{% endfor %}{% endfor %}{% assign liste_u = liste_u | split: '¦' | uniq | join: ', ' %}{% if liste_u != blank %}| Domaine expéditeur | `{{ liste_u }}` |
                {% endif %}{% assign liste_u = source.source.ip | join: '¦' | append: '¦' %}{% for element in alerte.evidence %}{% if element.ip_address != blank %}{% assign liste_u = liste_u | append: element.ip_address | append: '¦' %}{% endif %}{% endfor %}{% assign liste_u = liste_u | split: '¦' | uniq %}{% for element_u in liste_u %}{% if element_u != blank %}| IP citée par l'alerte | {{ element_u }} |
                {% endif %}{% endfor %}{% if source.user_agent.original != blank %}| Navigateur | `{{ source.user_agent.original }}` |
                {% endif %}{% assign valeur = source.threat.technique.subtechnique.id | join: ', ' %}{% if valeur != blank %}| MITRE | {{ valeur }} ({{ source.threat.tactic.name | join: ', ' }}) |
                {% endif %}
                {% else %}- Autre alerte : {{ doc._source.m365_defender.incident.alert.title }} ({{ doc._source.m365_defender.incident.alert.severity }})
                {% endif %}{% endunless %}{% endfor %}

          - name: ajouter_observables
            type: cases.addObservables
            if: "variables.a_obs : oui"
            on-failure:
              continue: true
            with:
              case_id: "{{ variables.case_id }}"
              observables: "${{ variables.obs_json | json_parse }}"

          # Un kit par scenario, sur l'alerte la plus complete
          - name: choisir_kits
            type: data.set
            with:
              lancer_compte: "{% if variables.alerte_compte == blank or variables.verdict == 'faux_positif_probable' %}non{% else %}oui{% endif %}"
              lancer_malware: "{% if variables.alerte_malware == blank or variables.verdict == 'faux_positif_probable' %}non{% else %}oui{% endif %}"
              lancer_exfiltration: "{% if variables.alerte_exfiltration == blank or variables.verdict == 'faux_positif_probable' %}non{% else %}oui{% endif %}"
              lancer_vuln: "{% if variables.alerte_vuln == blank or variables.verdict == 'faux_positif_probable' %}non{% else %}oui{% endif %}"
              lancer_phishing: "{% if variables.alerte_phishing == blank or variables.verdict == 'faux_positif_probable' %}non{% else %}oui{% endif %}"

          - name: kit_compte
            type: workflow.execute
            if: "variables.lancer_compte : oui"
            on-failure:
              continue: true
            with:
              workflow-id: kit-compromission-compte-2
              inputs:
                case_id: "{{ variables.case_id }}"
                alert_id: "{{ variables.alerte_compte }}"

          - name: kit_malware
            type: workflow.execute
            if: "variables.lancer_malware : oui"
            on-failure:
              continue: true
            with:
              workflow-id: kit-malware-2
              inputs:
                case_id: "{{ variables.case_id }}"
                alert_id: "{{ variables.alerte_malware }}"

          - name: kit_exfiltration
            type: workflow.execute
            if: "variables.lancer_exfiltration : oui"
            on-failure:
              continue: true
            with:
              workflow-id: kit-exfiltration-2
              inputs:
                case_id: "{{ variables.case_id }}"
                alert_id: "{{ variables.alerte_exfiltration }}"

          - name: kit_vuln
            type: workflow.execute
            if: "variables.lancer_vuln : oui"
            on-failure:
              continue: true
            with:
              workflow-id: kit-exploitation-vuln-2
              inputs:
                case_id: "{{ variables.case_id }}"
                alert_id: "{{ variables.alerte_vuln }}"

          - name: kit_phishing
            type: workflow.execute
            if: "variables.lancer_phishing : oui"
            on-failure:
              continue: true
            with:
              workflow-id: kit-phishing-2
              inputs:
                case_id: "{{ variables.case_id }}"
                alert_id: "{{ variables.alerte_phishing }}"

          # Adresses, domaines et fichiers de toutes les alertes, en une recherche
          - name: chercher_ioc
            type: elasticsearch.request
            on-failure:
              continue: true
            with:
              method: POST
              path: "/{{ consts.index_forti }},{{ consts.index_endpoint }},{{ consts.index_serveur }}/_search"
              body:
                track_total_hits: true
                size: 0
                query:
                  bool:
                    filter:
                      - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                    should:
                      - terms: { destination.ip: "${{ variables.ioc_ips | default: '255.255.255.255' | split: ',' }}" }
                      - terms: { source.ip: "${{ variables.ioc_ips | default: '255.255.255.255' | split: ',' }}" }
                      - terms: { destination.domain: "${{ variables.domaines | default: 'aucun-domaine' | split: ',' }}" }
                      - terms: { url.domain: "${{ variables.domaines | default: 'aucun-domaine' | split: ',' }}" }
                      - terms: { dns.question.name: "${{ variables.domaines | default: 'aucun-domaine' | split: ',' }}" }
                      - terms: { file.hash.sha256: "${{ variables.empreintes | default: 'aucune-empreinte' | split: ',' }}" }
                      - terms: { process.hash.sha256: "${{ variables.empreintes | default: 'aucune-empreinte' | split: ',' }}" }
                    minimum_should_match: 1
                aggs:
                  postes: { terms: { field: host.name, size: 5 } }
                  sources: { terms: { field: source.ip, size: 5 } }

          - name: bilan
            type: data.set
            with:
              bilan_kits: "{% if variables.lancer_compte == 'oui' %}{{ steps.kit_compte.output.niveau | strip | default: 'non renseigné' }}¦Compromission de compte¦{{ steps.kit_compte.output.resume | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_compte.output.decision | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_compte.output.machine | strip }}§{% endif %}{% if variables.lancer_malware == 'oui' %}{{ steps.kit_malware.output.niveau | strip | default: 'non renseigné' }}¦Malware¦{{ steps.kit_malware.output.resume | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_malware.output.decision | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_malware.output.machine | strip }}§{% endif %}{% if variables.lancer_exfiltration == 'oui' %}{{ steps.kit_exfiltration.output.niveau | strip | default: 'non renseigné' }}¦Exfiltration¦{{ steps.kit_exfiltration.output.resume | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_exfiltration.output.decision | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_exfiltration.output.machine | strip }}§{% endif %}{% if variables.lancer_vuln == 'oui' %}{{ steps.kit_vuln.output.niveau | strip | default: 'non renseigné' }}¦Exploitation de vulnérabilité¦{{ steps.kit_vuln.output.resume | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_vuln.output.decision | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_vuln.output.machine | strip }}§{% endif %}{% if variables.lancer_phishing == 'oui' %}{{ steps.kit_phishing.output.niveau | strip | default: 'non renseigné' }}¦Phishing¦{{ steps.kit_phishing.output.resume | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_phishing.output.decision | strip | replace: '¦', ' ' | replace: '§', ' ' }}¦{{ steps.kit_phishing.output.machine | strip }}§{% endif %}{% assign n = steps.chercher_ioc.output.hits.total.value | default: 0 %}{% if steps.chercher_ioc.error %}incomplet¦Indicateurs¦recherche des adresses et domaines en erreur¦¦§{% elsif n > 0 %}suspect¦Indicateurs¦{{ n }} évènement(s) avec une adresse, un domaine ou un fichier des alertes, depuis : {% for b in steps.chercher_ioc.output.aggregations.sources.buckets %}{{ b.key }} ({{ b.doc_count }}) {% endfor %}¦¦§{% endif %}"
              kits_absents: "{% if variables.lancer_compte == 'oui' and steps.kit_compte.error %}`kit-compromission-compte-2` ({{ steps.kit_compte.error.message | default: 'erreur' | strip_newlines | truncate: 120 }}) {% endif %}{% if variables.lancer_malware == 'oui' and steps.kit_malware.error %}`kit-malware-2` ({{ steps.kit_malware.error.message | default: 'erreur' | strip_newlines | truncate: 120 }}) {% endif %}{% if variables.lancer_exfiltration == 'oui' and steps.kit_exfiltration.error %}`kit-exfiltration-2` ({{ steps.kit_exfiltration.error.message | default: 'erreur' | strip_newlines | truncate: 120 }}) {% endif %}{% if variables.lancer_vuln == 'oui' and steps.kit_vuln.error %}`kit-exploitation-vuln-2` ({{ steps.kit_vuln.error.message | default: 'erreur' | strip_newlines | truncate: 120 }}) {% endif %}{% if variables.lancer_phishing == 'oui' and steps.kit_phishing.error %}`kit-phishing-2` ({{ steps.kit_phishing.error.message | default: 'erreur' | strip_newlines | truncate: 120 }}) {% endif %}"
              alertes_sans_scenario: "{% if variables.alerte_compte == blank and variables.alerte_malware == blank and variables.alerte_exfiltration == blank and variables.alerte_vuln == blank and variables.alerte_phishing == blank %}oui{% else %}non{% endif %}"

          - name: note_utile
            type: data.set
            with:
              a_completer: "{% if variables.kits_absents != blank or variables.alertes_sans_scenario == 'oui' %}oui{% else %}non{% endif %}"

          - name: note_kits
            type: cases.addComment
            if: "variables.a_completer : oui"
            on-failure:
              continue: true
            with:
              case_id: "{{ variables.case_id }}"
              comment: |
                ## Analyse à compléter à la main
                {% if variables.kits_absents != blank %}- Kits en échec (désactivés ou en erreur) : {{ variables.kits_absents }}
                {% endif %}{% if variables.alertes_sans_scenario == 'oui' %}- Aucun scénario ne correspond aux techniques MITRE de ces alertes.
                {% endif %}

          # En dernier : une alerte n'est marquee traitee qu'une fois analysee
          - name: poser_tags
            type: cases.addTags
            on-failure:
              retry:
                max-attempts: 2
                delay: 2s
              continue: true
            with:
              case_id: "{{ variables.case_id }}"
              tags: "${{ variables.tags_txt | split: '¦' | uniq }}"

      - name: relire_case
        type: cases.findCases
        with:
          owner: "securitySolution"
          tags: "defender-incident-{{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}"
          perPage: 1

      - name: calcul_synchro
        type: data.set
        with:
          synchro: "{% assign source = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident %}{% assign phrase = source.severity | downcase %}{% if phrase == 'high' %}{% assign cible = 'high' %}{% elsif phrase == 'medium' %}{% assign cible = 'medium' %}{% else %}{% assign cible = 'low' %}{% endif %}{% assign case_lu = steps.relire_case.output.cases[0] %}{% assign a_faire = false %}{% if cible != case_lu.severity %}{% assign a_faire = true %}{% endif %}{% assign titre = 'MDE #' | append: source.alert.incident_id | append: ' - ' | append: source.display_name %}{% if case_lu.title != titre %}{% assign a_faire = true %}{% endif %}{% if source.status == 'resolved' %}{% unless case_lu.tags contains 'defender-resolved' %}{% assign a_faire = true %}{% endunless %}{% endif %}{% if a_faire %}oui{% else %}non{% endif %}"
          synchro_titre: "{% assign source = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident %}{% assign case_lu = steps.relire_case.output.cases[0] %}{% assign titre = 'MDE #' | append: source.alert.incident_id | append: ' - ' | append: source.display_name %}{% if case_lu.title != titre %}oui{% else %}non{% endif %}"

      - name: synchro_necessaire
        type: if
        condition: "variables.synchro : oui"
        steps:
          - name: synchro_titre
            type: cases.setTitle
            if: "variables.synchro_titre : oui"
            on-failure:
              retry:
                max-attempts: 3
                delay: 5s
              continue: true
            with:
              case_id: "{{ steps.relire_case.output.cases[0].id }}"
              title: "{% assign incident = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident %}MDE #{{ incident.alert.incident_id }} - {{ incident.display_name }}"

          - name: synchro_sev_high
            type: cases.setSeverity
            if: "steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.severity : high and not steps.relire_case.output.cases[0].severity : high"
            on-failure:
              retry:
                max-attempts: 3
                delay: 5s
              continue: true
            with:
              case_id: "{{ steps.relire_case.output.cases[0].id }}"
              severity: high

          - name: synchro_sev_medium
            type: cases.setSeverity
            if: "steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.severity : medium and not steps.relire_case.output.cases[0].severity : medium"
            on-failure:
              retry:
                max-attempts: 3
                delay: 5s
              continue: true
            with:
              case_id: "{{ steps.relire_case.output.cases[0].id }}"
              severity: medium

          - name: synchro_sev_low
            type: cases.setSeverity
            if: "not steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.severity : high and not steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.severity : medium and not steps.relire_case.output.cases[0].severity : low"
            on-failure:
              retry:
                max-attempts: 3
                delay: 5s
              continue: true
            with:
              case_id: "{{ steps.relire_case.output.cases[0].id }}"
              severity: low

          - name: fermer_case
            type: cases.closeCase
            if: "steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.status : resolved and consts.fermer_si_resolu : true"
            on-failure:
              continue: true
            with:
              case_id: "{{ steps.relire_case.output.cases[0].id }}"

          - name: tag_resolu
            type: cases.addTags
            if: "steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.status : resolved"
            on-failure:
              continue: true
            with:
              case_id: "{{ steps.relire_case.output.cases[0].id }}"
              tags: ["defender-resolved"]

          - name: note_synchro
            type: cases.addComment
            if: "not steps.trouver_case.output.total : 0 or steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.status : resolved"
            on-failure:
              continue: true
            with:
              case_id: "{{ steps.relire_case.output.cases[0].id }}"
              comment: |
                {% assign incident_2 = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident -%}
                ## Case aligné sur Defender
                - Sévérité : {{ incident_2.severity }}
                - Statut Defender : {{ incident_2.status }}{% if incident_2.status == 'resolved' %} - {% if consts.fermer_si_resolu %}Case fermé automatiquement{% else %}tag `defender-resolved` ajouté, fermeture à décider par l'analyste{% endif %}{% endif %}
                {% if incident_2.classification and incident_2.classification != 'unknown' %}- Classification : {{ incident_2.classification }} ({{ incident_2.determination | default: '-' }})
                {% endif %}
                _[Exécution]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_

      - name: enrichissement
        type: if
        condition: "steps.trouver_case.output.total : 0 or variables.nouvelle_alerte : oui"
        steps:

          - name: preparer_depot
            type: data.set
            with:
              depot_case: "MDE-{{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}"
              depot_racine: "1_identification/{{ 'now' | date: '%Y-%m-%d_%Hh%M', 'UTC' }}-UTC_{{ execution.id | slice: 0, 8 }}"
              sources: "${{ 'fortinet_fortigate~' | append: consts.index_forti | append: '¦cisco_ise~' | append: consts.index_cisco | append: '¦system.security~' | append: consts.index_endpoint | append: '¦system.system~' | append: consts.index_system | append: '¦windows.forwarded~' | append: consts.index_serveur | append: '¦' | append: consts.index_poste | split: '¦' }}"

          - name: deposer_defender
            type: http
            connector-id: "connecteur-preuves"
            timeout: 120s
            on-failure:
              retry:
                max-attempts: 3
                delay: 5s
              continue: true
            with:
              path: "/"
              method: POST
              headers:
                Content-Type: application/json
              body:
                case_id: "{{ variables.depot_case }}"
                racine: "{{ variables.depot_racine }}"
                dossier: "{{ variables.depot_racine }}/logs_siem"
                nom: "m365_defender.incident.json"
                workflow: "{{ workflow.name }}"
                execution_id: "{{ execution.id }}"
                commande: "GET /{{ consts.defender_incident }}/_search : incident_id = {{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}, @timestamp >= {{ consts.heure }}, un document par alerte, 100 au plus"
                contenu: "${{ steps.read_defender.output }}"

          - name: noter_defender
            type: data.set
            with:
              preuves: "{% assign rep = steps.deposer_defender.output %}{% if rep.data %}{% assign rep = rep.data %}{% endif %}m365_defender.incident¦{{ steps.read_defender.output.hits.hits | size }}¦{{ steps.read_defender.output.hits.hits | size }}¦{{ rep.sha256 | default: 'ECHEC' }}§"

          - name: preserver_sources
            type: foreach
            foreach: "${{ variables.sources }}"
            on-failure:
              continue: true
            iteration-on-failure:
              continue: true
            steps:
              - name: source_courante
                type: data.set
                with:
                  source_nom: "{{ foreach.item | split: '~' | first }}"
                  source_index: "{{ foreach.item | split: '~' | last }}"

              - name: lire_source
                type: elasticsearch.request
                on-failure:
                  continue: true
                with:
                  method: POST
                  path: "/{{ variables.source_index }}/_search"
                  body:
                    track_total_hits: true
                    size: "${{ consts.preuve_max }}"
                    sort:
                      - _score: { order: desc }
                      - "@timestamp": { order: desc }
                    query:
                      bool:
                        filter:
                          - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                          - bool:
                              should:
                                - regexp: { host.name: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                                - regexp: { host.hostname: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                                - terms: { user.name: "${{ variables.comptes_liste }}" }
                                - terms: { source.ip: "${{ variables.ips_liste }}" }
                              minimum_should_match: 1
                        should:
                          - terms: { event.code: ["1100", "1102", "104", "4625", "4648", "4672", "4688", "4697", "4698", "4702", "4719", "4720", "4728", "4732", "4740", "4756", "4771", "7045"], boost: 10 }
                          - distance_feature: { field: "@timestamp", origin: "{{ variables.debut_iso }}", pivot: "1h" }

              - name: deposer_source
                type: http
                if: "not steps.lire_source.output.hits.total.value : 0"
                connector-id: "connecteur-preuves"
                timeout: 120s
                on-failure:
                  retry:
                    max-attempts: 3
                    delay: 5s
                  continue: true
                with:
                  path: "/"
                  method: POST
                  headers:
                    Content-Type: application/json
                  body:
                    case_id: "{{ variables.depot_case }}"
                    racine: "{{ variables.depot_racine }}"
                    dossier: "{{ variables.depot_racine }}/logs_siem"
                    nom: "{{ variables.source_nom }}.json"
                    workflow: "{{ workflow.name }}"
                    execution_id: "{{ execution.id }}"
                    commande: "POST /{{ variables.source_index }}/_search : @timestamp de {{ variables.debut_iso }} -{{ consts.marge }} a {{ variables.fin_iso }} +{{ consts.marge }} ET (host.name ou host.hostname ~ {{ variables.postes_motif }} OU user.name dans [{{ variables.comptes_liste | join: ', ' }}] OU source.ip dans [{{ variables.ips_liste | join: ', ' }}]), codes Windows sensibles d abord puis evenements les plus proches de {{ variables.debut_iso }}, {{ consts.preuve_max }} au plus"
                    requete:
                      track_total_hits: true
                      size: "${{ consts.preuve_max }}"
                      sort:
                        - _score: { order: desc }
                        - "@timestamp": { order: desc }
                      query:
                        bool:
                          filter:
                            - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                            - bool:
                                should:
                                  - regexp: { host.name: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                                  - regexp: { host.hostname: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                                  - terms: { user.name: "${{ variables.comptes_liste }}" }
                                  - terms: { source.ip: "${{ variables.ips_liste }}" }
                                minimum_should_match: 1
                          should:
                            - terms: { event.code: ["1100", "1102", "104", "4625", "4648", "4672", "4688", "4697", "4698", "4702", "4719", "4720", "4728", "4732", "4740", "4756", "4771", "7045"], boost: 10 }
                            - distance_feature: { field: "@timestamp", origin: "{{ variables.debut_iso }}", pivot: "1h" }
                    contenu: "${{ steps.lire_source.output }}"

              - name: noter_source
                type: data.set
                with:
                  preuves: "{% assign rep = steps.deposer_source.output %}{% if rep.data %}{% assign rep = rep.data %}{% endif %}{% assign attendu = '/' | append: variables.source_nom | append: '.json' %}{{ variables.preuves }}{{ variables.source_nom }}¦{{ steps.lire_source.output.hits.total.value | default: '-' }}¦{{ steps.lire_source.output.hits.hits | size }}¦{% if steps.lire_source.output.hits.total.value == 0 %}VIDE{% elsif rep.chemin contains attendu %}{{ rep.sha256 }}{% else %}ECHEC{% endif %}§"

          - name: agents_elastic
            type: kibana.request
            if: "variables.a_hote : oui"
            on-failure:
              continue: true
            with:
              method: GET
              path: /api/fleet/agents
              query:
                perPage: 100
                kuery: 'local_metadata.host.hostname : ({{ variables.postes_kuery }})'

          - name: collect_identity_entra
            type: elasticsearch.search
            on-failure:
              continue: true
            with:
              index: "{{ consts.index_entra }}"
              size: 20
              sort:
                - "@timestamp": { order: desc }
              query:
                bool:
                  should:
                    - terms: { user.email: "${{ variables.upns_liste }}" }
                    - terms: { user.name: "${{ variables.comptes_liste }}" }
                  minimum_should_match: 1

          - name: collect_logons
            type: elasticsearch.request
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
                      - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                      - terms: { event.code: ["4624", "4625", "4648", "4740", "4768", "4769", "4771"] }
                    must_not:
                      - terms: { user.name: ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"] }
                      - wildcard: { user.name: { value: "*$" } }
                      - prefix: { user.name: { value: "DWM-" } }
                      - prefix: { user.name: { value: "UMFD-" } }
                    should:
                      - regexp: { host.name: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                      - term: { host.name: { value: "{{ steps.read_defender.output.hits.hits[0]._source.related.hosts | join: ',' | split: ',' | first }}", case_insensitive: true } }
                    minimum_should_match: 1
                aggs:
                  par_code: { terms: { field: event.code, size: 10 } }
                  par_machine: { terms: { field: host.name, size: 60 }, aggs: { echecs: { filter: { terms: { event.code: ["4625", "4771"] } } } } }
                  par_compte: { terms: { field: user.name, size: 10 } }
                  par_ip_source: { terms: { field: source.ip, size: 10 } }

          - name: collect_privileges
            type: elasticsearch.request
            on-failure:
              continue: true
            with:
              method: POST
              path: "/{{ consts.index_endpoint }},{{ consts.index_serveur }}/_search"
              body:
                track_total_hits: true
                size: 10
                sort:
                  - "@timestamp": { order: desc }
                query:
                  bool:
                    filter:
                      - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                      - terms: { event.code: ["4672", "4728", "4732", "4756"] }
                    must_not:
                      - terms: { user.name: ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"] }
                      - wildcard: { user.name: { value: "*$" } }
                      - prefix: { user.name: { value: "DWM-" } }
                      - prefix: { user.name: { value: "UMFD-" } }
                    should:
                      - terms: { user.name: "${{ variables.comptes_liste }}" }
                      - regexp: { host.name: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                    minimum_should_match: 1
                post_filter:
                  terms: { event.code: ["4728", "4732", "4756"] }
                aggs:
                  par_machine: { terms: { field: host.name, size: 60 } }
                  par_code: { terms: { field: event.code, size: 10 } }

          - name: collect_antiforensic
            type: elasticsearch.request
            on-failure:
              continue: true
            with:
              method: POST
              path: "/{{ consts.index_endpoint }},{{ consts.index_system }},{{ consts.index_serveur }}/_search"
              body:
                track_total_hits: true
                size: 10
                sort:
                  - "@timestamp": { order: desc }
                query:
                  bool:
                    filter:
                      - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                      - terms: { event.code: ["1100", "1102", "4719", "104"] }
                    should:
                      - regexp: { host.name: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                      - term: { host.name: { value: "{{ steps.read_defender.output.hits.hits[0]._source.related.hosts | join: ',' | split: ',' | first }}", case_insensitive: true } }
                    minimum_should_match: 1
                post_filter:
                  terms: { event.code: ["1102", "104"] }
                aggs:
                  par_machine: { terms: { field: host.name, size: 60 }, aggs: { effaces: { filter: { terms: { event.code: ["1102", "104"] } } } } }
                  par_code:
                    terms: { field: event.code, size: 10 }
                    aggs:
                      par_compte: { terms: { field: user.name, size: 5, missing: "-" } }
                      derniere: { max: { field: "@timestamp" } }

          - name: collect_forti_flux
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
                      - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                      - terms: { source.ip: "${{ variables.ips_liste }}" }
                aggs:
                  par_ip: { terms: { field: source.ip, size: 60 } }
                  top_destinations: { terms: { field: destination.ip, size: 10 } }
                  apres:
                    filter: { range: { "@timestamp": { gte: "{{ variables.debut_iso }}" } } }
                    aggs:
                      rares:
                        rare_terms: { field: destination.ip, max_doc_count: 5 }
                        aggs:
                          ports: { terms: { field: destination.port, size: 5 } }
                          pays: { terms: { field: destination.geo.country_iso_code, size: 1 } }
                          actions: { terms: { field: event.action, size: 3 } }
                          premier: { min: { field: "@timestamp" } }
                  top_pays: { terms: { field: destination.geo.country_iso_code, size: 10 } }
                  top_ports: { terms: { field: destination.port, size: 10 } }

          - name: collect_forti_vpn
            type: elasticsearch.request
            on-failure:
              continue: true
            with:
              method: POST
              path: "/{{ consts.index_forti }}/_search"
              body:
                track_total_hits: true
                size: 10
                sort:
                  - "@timestamp": { order: desc }
                query:
                  bool:
                    filter:
                      - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                      - terms: { fortinet.firewall.action: ["tunnel-up", "tunnel-down"] }
                    should:
                      - terms: { fortinet.firewall.xauthuser: "${{ variables.comptes_liste }}" }
                      - terms: { source.user.name: "${{ variables.comptes_liste }}" }
                    minimum_should_match: 1
                aggs:
                  ip_distantes: { terms: { field: source.ip, size: 10 } }
                  pays: { terms: { field: source.geo.country_iso_code, size: 10 } }

          - name: collect_cisco_ise
            type: elasticsearch.search
            on-failure:
              continue: true
            with:
              index: "{{ consts.index_cisco }}"
              size: 10
              sort:
                - "@timestamp": { order: desc }
              query:
                bool:
                  filter:
                    - range: { "@timestamp": { gte: "{{ variables.debut_iso }}||-{{ consts.marge }}", lte: "{{ variables.fin_iso }}||+{{ consts.marge }}" } }
                  should:
                    - terms: { user.name: "${{ variables.comptes_liste }}" }
                    - regexp: { host.hostname: { value: "{{ variables.postes_motif }}", case_insensitive: true } }
                  minimum_should_match: 1

          - name: verdict_deja_pose
            type: data.set
            with:
              verdict_pose: "{% assign valeur = 'verdict-' | append: variables.verdict %}{% if steps.relire_case.output.cases[0].tags contains valeur %}oui{% else %}non{% endif %}"

          - name: tag_verdict
            type: cases.addTags
            if: "variables.verdict_pose : non"
            on-failure:
              continue: true
            with:
              case_id: "{{ variables.case_id }}"
              tags:
                - "verdict-{{ variables.verdict }}"

          - name: conclure
            type: data.set
            with:
              premiere_analyse: "{% assign sortie_relire_case = steps.relire_case.output.cases[0].description %}{% if steps.trouver_case.output.total == 0 or sortie_relire_case contains 'Analyse automatique en cours' %}oui{% else %}non{% endif %}"
              conclusion: |-
                {% assign source = steps.read_defender.output.hits.hits[0]._source %}{% assign preuves = source.m365_defender.incident.alert.evidence %}{% assign hote = variables.hote %}{% assign ip = variables.ip_poste %}{% assign gravite = 'aucun indicateur dans les sources interrogées (non concluant si une source est muette)' %}{% if variables.bilan_kits contains 'incomplet¦' or variables.bilan_kits contains 'non renseigné¦' or variables.echecs != blank %}{% assign gravite = 'INCONNUE, analyse incomplète' %}{% endif %}{% if variables.bilan_kits contains 'suspect¦' or steps.collect_antiforensic.output.hits.hits[0] %}{% assign gravite = 'SUSPECTE' %}{% endif %}{% if variables.bilan_kits contains 'critique¦' %}{% assign gravite = 'CRITIQUE' %}{% endif %}{% if variables.bilan_kits == blank %}{% unless steps.collect_antiforensic.output.hits.hits[0] %}{% if variables.verdict == 'faux_positif_probable' %}{% assign gravite = 'NON ÉVALUÉE, scénarios non lancés' %}{% else %}{% assign gravite = 'NON ÉVALUÉE, aucun scénario abouti' %}{% endif %}{% endunless %}{% endif %}{% if variables.identifie_par == 'titre' %}**Attention : incident retrouvé par le titre de l'alerte seulement** (l'alerte reçue ne donnait aucun identifiant Defender) : vérifier que c'est le bon incident.

                {% endif %}| Gravité estimée par le kit | Sévérité Defender | Classement Defender | Alertes |
                |---|---|---|---|
                | **{{ gravite }}**{% if variables.premiere_analyse == 'non' %} (nouvelle alerte){% endif %} | {{ variables.signal_severite }} | {% case variables.verdict %}{% when 'reel' %}confirmé{% when 'faux_positif_probable' %}faux positif probable ({{ variables.signal_classification }}, {{ variables.signal_statut }}){% else %}pas encore classé{% endcase %} | {{ steps.read_defender.output.hits.hits | size }} |

                ### À retenir
                | Scénario | Niveau | Constat |
                |---|---|---|
                {% assign dits = '§' %}{% assign lignes = variables.bilan_kits | split: '§' | uniq %}{% for ligne_txt in lignes %}{% assign candidat = ligne_txt | split: '¦' %}{% assign fait = candidat[2] | split: '` : ' | last %}{% if candidat[1] != blank %}{% unless dits contains fait %}{% assign dits = dits | append: candidat[1] | append: candidat[2] | append: '§' %}| **{{ candidat[1] }}** | {% if candidat[0] == 'contenu' %}aucun indicateur trouvé{% elsif candidat[0] == 'incomplet' or candidat[0] == 'non renseigné' %}**analyse incomplète**{% elsif candidat[0] == 'critique' %}**critique**{% else %}{{ candidat[0] }}{% endif %} | {{ candidat[2] | strip_newlines | replace: '|', '│' }} |
                {% endunless %}{% endif %}{% endfor %}{% for doc_2 in steps.collect_antiforensic.output.hits.hits %}| **Traces effacées** | **critique** | journal {% if doc_2._source.event.code == '1102' %}Sécurité{% else %}système{% endif %} effacé le {{ doc_2._source['@timestamp'] | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }} sur {{ doc_2._source.host.name }} par `{{ doc_2._source.user.name | default: '-' }}` |
                {% endfor %}{% assign elements = variables.echecs | split: '¦' | uniq %}{% for element_ec in elements %}{% if element_ec != blank %}| **Échec** | **analyse incomplète** | un scénario a échoué pour « {{ element_ec }} », à relancer (détail dans les commentaires) |
                {% endif %}{% endfor %}{% if variables.bilan_kits == blank and variables.echecs == blank %}{% if variables.verdict == 'faux_positif_probable' %}| Aucun | non évalué | scénarios **volontairement non lancés** : Defender a classé l'incident en faux positif. À confirmer par un analyste. |
                {% else %}| Aucun | non évalué | **analyse manuelle nécessaire**. |
                {% endif %}{% endif %}
                {% assign decisions = '' %}{% assign cible = '' %}{% for ligne_txt in lignes %}{% assign candidat = ligne_txt | split: '¦' %}{% assign decisions = decisions | append: candidat[3] %}{% if cible == '' and candidat[0] == 'critique' and candidat[4] != blank %}{% assign cible = candidat[4] | downcase %}{% endif %}{% endfor %}{% if cible == '' %}{% assign cible = hote %}{% endif %}{% assign decisions = decisions | split: '~~' | uniq %}{% if decisions[0] != blank and variables.verdict != 'faux_positif_probable' %}### À décider maintenant
                {% for element_dec in decisions %}{% if element_dec != blank %}- {{ element_dec }}
                {% endif %}{% endfor %}
                Machine ou compte utilisé pour les soins : **prévenir le service avant de couper**.

                {% endif %}### Périmètre
                | Élément | Détail |
                |---|---|
                | Machines | {% if hote != blank %}{{ variables.machines }}{% else %}aucune dans les alertes{% endif %}{% if variables.machines contains ',' %} (recherches faites sur toutes){% elsif ip != blank %} (recherches faites sur `{{ hote }}`, {{ ip }}){% endif %} |
                | Comptes | {% if variables.comptes != blank %}{{ variables.comptes }}{% else %}aucun dans les alertes{% endif %} |
                | Activité vue par Defender | du {{ variables.debut }} au {{ variables.fin }} (heure de Bruxelles) |
                | Collecte sur le poste | {% if variables.verdict == 'faux_positif_probable' %}Faux positif probable : aucune collecte sans validation de l'analyste.{% elsif variables.bilan_kits contains 'critique¦' or variables.bilan_kits contains 'suspect¦' or steps.collect_antiforensic.output.hits.hits[0] %}{% assign cible_courte = cible | split: '.' | first | downcase %}{% assign agent_vu = '' %}{% assign statut_agent = '' %}{% for agent in steps.agents_elastic.output.items %}{% assign nom_court = agent.local_metadata.host.hostname | split: '.' | first | downcase %}{% if nom_court == cible_courte and statut_agent != 'online' %}{% assign agent_vu = cible %}{% assign statut_agent = agent.status %}{% endif %}{% endfor %}{% assign demandes = '' %}{% for agent in steps.relire_case.output.cases[0].tags %}{% if agent contains 'kf-collecte-' %}{% assign nom_court = agent | remove: 'kf-collecte-' %}{% unless nom_court contains '-fichier' %}{% if demandes != '' %}{% assign demandes = demandes | append: ', ' %}{% endif %}{% assign scenario = nom_court | split: '-' | first %}{% assign connus = '¦malware¦phishing¦compte¦exfiltration¦vulnerabilite¦' %}{% assign scenario_cle = '¦' | append: scenario | append: '¦' %}{% if connus contains scenario_cle %}{% assign prefixe = scenario | append: '-' %}{% assign nom_court = nom_court | remove_first: prefixe %}{% assign demandes = demandes | append: '`' | append: nom_court | append: '` (' | append: scenario | append: ')' | replace: '(vulnerabilite)', '(vulnérabilité)' %}{% else %}{% assign demandes = demandes | append: '`' | append: nom_court | append: '`' %}{% endif %}{% endunless %}{% endif %}{% endfor %}{% if demandes != '' %}Demandée sur {{ demandes }} : **accord attendu ou déjà donné**, voir les commentaires « Collecte ».{% elsif cible == blank %}Aucune machine dans l'alerte : identifier le poste avant toute collecte.{% elsif agent_vu == cible %}Possible sur `{{ cible }}` (agent Elastic {% if statut_agent == 'online' %}en ligne{% else %}**{{ statut_agent }}**{% endif %}) : lancer à la main la collecte du scénario.{% elsif steps.agents_elastic.error or cible != hote %}À faire sur `{{ cible }}` : vérifier d'abord qu'un agent Elastic y est en ligne (non vérifié ici).{% else %}Aucun agent Elastic trouvé pour `{{ cible }}` : collecte à faire par Defender ou à la main.{% endif %} Rien n'est lancé sans l'accord de l'analyste.{% elsif variables.bilan_kits == blank or variables.echecs != blank or variables.bilan_kits contains 'incomplet¦' or variables.bilan_kits contains 'non renseigné¦' %}À décider après l'analyse manuelle : l'analyse automatique est incomplète.{% else %}Aucune collecte proposée : aucun indicateur dans les sources interrogées. Résultat non concluant tant que la couverture des sources n'est pas vérifiée (un 0 peut venir d'une source qui n'envoie rien).{% endif %} |

                _Conclusion automatique du {{ now | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }}, à valider par un analyste. [Incident Defender]({{ source.m365_defender.incident.alert.incident_web_url.original }}) - [exécution]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_

          - name: ecrire_conclusion
            type: cases.updateCase
            if: "variables.premiere_analyse : oui"
            on-failure:
              retry:
                max-attempts: 2
                delay: 2s
              continue: true
            with:
              case_id: "{{ variables.case_id }}"
              updates:
                description: "{{ variables.conclusion }}"

          - name: conclusion_a_commenter
            type: data.set
            with:
              a_commenter: "{% if variables.premiere_analyse == 'non' or steps.ecrire_conclusion.error %}oui{% else %}non{% endif %}"

          - name: synthese_enrichissement
            type: cases.addComment
            if: "variables.a_commenter : oui"
            with:
              case_id: "{{ variables.case_id }}"
              comment: |
                {% if variables.premiere_analyse == 'non' %}## Mise à jour : nouvelle alerte dans cet incident
                _La conclusion du haut du Case n'est pas réécrite : lire les deux._
                {% else %}## Conclusion
                {% endif %}
                {{ variables.conclusion }}

          - name: synthese_defender
            type: cases.addComment
            on-failure:
              fallback:
                - name: synthese_defender_secours
                  type: cases.addComment
                  with:
                    case_id: "{{ variables.case_id }}"
                    comment: |
                      ## Synthèse Defender refusée par Kibana (sans doute trop longue)
                      _[Résultats complets]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_
              continue: true
            with:
              case_id: "{{ variables.case_id }}"
              comment: |
                {% assign incident_2 = steps.read_defender.output.hits.hits[0]._source.m365_defender.incident %}{% assign total_af = 0 %}{% for groupe in steps.collect_antiforensic.output.aggregations.par_code.buckets %}{% assign total_af = total_af | plus: groupe.doc_count %}{% endfor %}{% assign total_pr = 0 %}{% for groupe in steps.collect_privileges.output.aggregations.par_code.buckets %}{% assign total_pr = total_pr | plus: groupe.doc_count %}{% endfor %}## Synthèse Defender et enrichissement
                **Verdict Defender : {% case variables.verdict %}{% when 'reel' %}réel{% when 'faux_positif_probable' %}faux positif probable{% else %}à vérifier{% endcase %}** - sévérité `{{ variables.signal_severite }}`, statut `{{ variables.signal_statut }}`, classement `{{ variables.signal_classification }}`

                | Alerte | Sévérité | Menace | Action | MITRE |
                |---|---|---|---|---|
                {% for doc in steps.read_defender.output.hits.hits %}{% assign alerte = doc._source.m365_defender.incident.alert %}| {{ alerte.title | replace: '|', '/' | strip_newlines }} | {{ alerte.severity | default: '-' }} | {{ alerte.threat_display_name | default: '-' | replace: '|', '/' | strip_newlines }} | {{ doc._source.event.action | join: ', ' | default: '-' }} | {{ doc._source.threat.technique.subtechnique.id | default: doc._source.threat.technique.id | join: ', ' | default: '-' }} |
                {% endfor %}
                {% if variables.hote == blank %}**Aucune machine dans l'alerte** : recherches par le compte seulement, un « 0 » ne prouve rien.

                {% elsif variables.machines contains ',' %}**Plusieurs machines dans l'incident** : chiffres cumulés, détail par machine plus bas.

                {% endif %}| Source | Résultats | L'essentiel |
                |---|---|---|
                | Connexions | {% if steps.collect_logons.error %}**erreur**{% else %}{{ steps.collect_logons.output.hits.total.value | default: 0 }}{% endif %} | {% for groupe in steps.collect_logons.output.aggregations.par_code.buckets %}{% unless forloop.first %}, {% endunless %}{{ groupe.doc_count }} {% case groupe.key %}{% when '4624' %}réussie(s){% when '4625' %}échec(s){% when '4648' %}avec les identifiants d'un autre compte{% when '4740' %}**verrouillage(s)**{% when '4771' %}échec(s) Kerberos{% when '4768' %}ticket(s) Kerberos{% when '4769' %}ticket(s) de service{% else %}{{ groupe.key }}{% endcase %}{% else %}-{% endfor %}{% if steps.collect_logons.output.aggregations.par_compte.buckets[0] %} ; comptes : {% for groupe in steps.collect_logons.output.aggregations.par_compte.buckets limit: 5 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }} ({{ groupe.doc_count }}){% endfor %}{% endif %}{% if steps.collect_logons.output.aggregations.par_ip_source.buckets[0] %} ; depuis : {% for groupe in steps.collect_logons.output.aggregations.par_ip_source.buckets limit: 5 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }} ({{ groupe.doc_count }}){% endfor %}{% endif %} |
                | Privilèges et groupes | {% if steps.collect_privileges.error %}**erreur**{% else %}{{ total_pr }}{% endif %} | {% for groupe in steps.collect_privileges.output.aggregations.par_code.buckets %}{% unless forloop.first %}, {% endunless %}{{ groupe.doc_count }} {% case groupe.key %}{% when '4672' %}session(s) avec privilèges{% else %}ajout(s) à un groupe{% endcase %}{% else %}-{% endfor %}{% for doc in steps.collect_privileges.output.hits.hits limit: 3 %}{% if forloop.first %} ; {% else %}, {% endif %}`{{ doc._source.group.name | default: doc._source.winlog.event_data.TargetUserName | default: '-' }}` par {{ doc._source.user.name | default: '-' }} ({{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }}){% endfor %} |
                | Traces et audit | {% if steps.collect_antiforensic.error %}**erreur**{% else %}{{ total_af }}{% endif %} | {% for doc in steps.collect_antiforensic.output.hits.hits %}**journal effacé** sur {{ doc._source.host.name | split: '.' | first | default: '-' }} par {{ doc._source.user.name | default: '-' }} ({{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }}) ; {% endfor %}{% for groupe in steps.collect_antiforensic.output.aggregations.par_code.buckets %}{% if groupe.key == '4719' %}audit modifié {{ groupe.doc_count }} fois par {% for groupe in groupe.par_compte.buckets limit: 3 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }} ({{ groupe.doc_count }}){% endfor %} ; {% elsif groupe.key == '1100' %}journalisation arrêtée {{ groupe.doc_count }} fois (normal au redémarrage){% endif %}{% else %}-{% endfor %} |
                | Réseau (FortiGate) | {% if variables.a_ip == 'non' %}non recherché (pas d'IP){% else %}{% if steps.collect_forti_flux.error %}**erreur**{% else %}{{ steps.collect_forti_flux.output.hits.total.value | default: 0 }}{% endif %}{% endif %} | {% if steps.collect_forti_flux.output.aggregations.top_destinations.buckets[0] %}vers : {% for groupe in steps.collect_forti_flux.output.aggregations.top_destinations.buckets limit: 5 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }} ({{ groupe.doc_count }}){% endfor %}{% if steps.collect_forti_flux.output.aggregations.top_pays.buckets[0] %} ; pays : {% for groupe in steps.collect_forti_flux.output.aggregations.top_pays.buckets limit: 10 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }}{% endfor %}{% endif %} ; ports : {% for groupe in steps.collect_forti_flux.output.aggregations.top_ports.buckets limit: 10 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }}{% endfor %}{% if steps.collect_forti_flux.output.aggregations.apres.rares.buckets[0] %} ; **peu contactées après l'alerte** : {% for groupe in steps.collect_forti_flux.output.aggregations.apres.rares.buckets limit: 5 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }}{% if groupe.pays.buckets[0] %} ({{ groupe.pays.buckets[0].key }}){% endif %}{% endfor %}{% assign nb_rares = steps.collect_forti_flux.output.aggregations.apres.rares.buckets | size %}{% if nb_rares > 5 %} et {{ nb_rares | minus: 5 }} autre(s){% endif %}{% endif %}{% else %}-{% endif %} |
                | VPN | {% if steps.collect_forti_vpn.error %}**erreur**{% else %}{{ steps.collect_forti_vpn.output.hits.total.value | default: 0 }}{% endif %} | {% if steps.collect_forti_vpn.output.aggregations.ip_distantes.buckets[0] %}depuis {% for groupe in steps.collect_forti_vpn.output.aggregations.ip_distantes.buckets limit: 5 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }} ({{ groupe.doc_count }}){% endfor %} ; pays : {% for groupe in steps.collect_forti_vpn.output.aggregations.pays.buckets limit: 5 %}{% unless forloop.first %}, {% endunless %}{{ groupe.key }}{% endfor %}{% else %}-{% endif %} |
                | Cisco ISE | {% if steps.collect_cisco_ise.error %}**erreur**{% else %}{{ steps.collect_cisco_ise.output.hits.total.value | default: 0 }}{% endif %} | {% for doc in steps.collect_cisco_ise.output.hits.hits limit: 3 %}{% unless forloop.first %}, {% endunless %}{{ doc._source.user.name }} sur {{ doc._source.host.hostname }} : {{ doc._source.event.outcome }} ({{ doc._source['@timestamp'] | date: '%d/%m %H:%M:%S', 'Europe/Brussels' }}){% else %}-{% endfor %} |
                | Entra ID | {% if steps.collect_identity_entra.error %}**erreur**{% else %}{{ steps.collect_identity_entra.output.hits.total.value | default: 0 }}{% endif %} | {% assign vu = '¦' %}{% assign nombre = 0 %}{% for doc in steps.collect_identity_entra.output.hits.hits %}{% assign utilisateur = doc._source.user %}{% assign candidat = utilisateur.name | default: utilisateur.email | append: '¦' %}{% assign donnee = '¦' | append: candidat %}{% unless vu contains donnee %}{% assign vu = vu | append: candidat %}{% if nombre > 0 %} ; {% endif %}{% assign nombre = nombre | plus: 1 %}{{ utilisateur.full_name | default: utilisateur.name | default: '-' }}, compte actif : {{ utilisateur.enabled | default: '-' }}{% endunless %}{% endfor %}{% if nombre == 0 %}-{% endif %} |
                | Agent Elastic | {% if variables.hote == blank %}non recherché{% else %}{% if steps.agents_elastic.error %}**erreur**{% else %}{{ steps.agents_elastic.output.items | size | default: 0 }}{% endif %}{% endif %} | {% for agent_2 in steps.agents_elastic.output.items %}{{ agent_2.local_metadata.host.hostname }} : {{ agent_2.status }} {% else %}-{% endfor %} |

                {% if variables.machines contains ',' %}### Par machine
                | Machine | IP | Connexions | Échecs | Privilèges et groupes | Journaux effacés | Réseau | Agent Elastic |
                |---|---|---|---|---|---|---|---|
                {% assign liste = variables.postes_ip | split: '¦' %}{% for element_l in liste limit: 30 %}{% assign marque = element_l | split: '~' | first %}{% assign indice = element_l | split: '~' | slice: 1, 1 | first %}{% if marque != blank %}| {{ marque }} | {% assign ip_liste = indice | split: ',' %}{% if indice == ',' or indice == blank %}-{% else %}{% for element_il in ip_liste %}{% if element_il != blank %}{{ element_il }} {% endif %}{% endfor %}{% endif %} | {% assign nombre = 0 %}{% for groupe in steps.collect_logons.output.aggregations.par_machine.buckets %}{% assign nom_court = groupe.key | split: '.' | first | downcase %}{% if nom_court == marque %}{% assign nombre = nombre | plus: groupe.doc_count %}{% endif %}{% endfor %}{{ nombre }} | {% assign nombre = 0 %}{% for groupe in steps.collect_logons.output.aggregations.par_machine.buckets %}{% assign nom_court = groupe.key | split: '.' | first | downcase %}{% if nom_court == marque %}{% assign nombre = nombre | plus: groupe.echecs.doc_count %}{% endif %}{% endfor %}{{ nombre }} | {% assign nombre = 0 %}{% for groupe in steps.collect_privileges.output.aggregations.par_machine.buckets %}{% assign nom_court = groupe.key | split: '.' | first | downcase %}{% if nom_court == marque %}{% assign nombre = nombre | plus: groupe.doc_count %}{% endif %}{% endfor %}{{ nombre }} | {% assign nombre = 0 %}{% for groupe in steps.collect_antiforensic.output.aggregations.par_machine.buckets %}{% assign nom_court = groupe.key | split: '.' | first | downcase %}{% if nom_court == marque %}{% assign nombre = nombre | plus: groupe.effaces.doc_count %}{% endif %}{% endfor %}{% if nombre > 0 %}**{{ nombre }}**{% else %}0{% endif %} | {% if indice == ',' or indice == blank %}non recherché{% else %}{% assign nombre = 0 %}{% for groupe in steps.collect_forti_flux.output.aggregations.par_ip.buckets %}{% assign nom_court = ',' | append: groupe.key | append: ',' %}{% if indice contains nom_court %}{% assign nombre = nombre | plus: groupe.doc_count %}{% endif %}{% endfor %}{{ nombre }}{% endif %} | {% assign phrase = 'aucun' %}{% for agent in steps.agents_elastic.output.items %}{% assign nom_court_2 = agent.local_metadata.host.hostname | split: '.' | first | downcase %}{% if nom_court_2 == marque and phrase != 'online' %}{% assign phrase = agent.status %}{% endif %}{% endfor %}{{ phrase }} |
                {% endif %}{% endfor %}
                Une machine à 0 partout n'envoie peut-être pas ses journaux : ce n'est pas la preuve qu'elle est saine.

                {% endif %}_Recherche : {{ consts.marge }} avant et après l'activité ({{ variables.debut }} - {{ variables.fin }}). « 0 » peut aussi vouloir dire que la source n'envoie rien. [Requêtes et résultats]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_

          - name: lire_rapports
            type: kibana.request
            on-failure:
              continue: true
            with:
              method: GET
              path: "/api/cases/{{ variables.case_id }}/comments/_find?perPage=100&sortOrder=asc"

          - name: preserver_preuves
            type: http
            connector-id: "connecteur-preuves"
            timeout: 120s
            on-failure:
              retry:
                max-attempts: 3
                delay: 5s
              continue: true
            with:
              path: "/"
              method: POST
              headers:
                Content-Type: application/json
              body:
                case_id: "{{ variables.depot_case }}"
                racine: "{{ variables.depot_racine }}"
                dossier: "{{ variables.depot_racine }}"
                nom: "synthese.json"
                workflow: "{{ workflow.name }}"
                execution_id: "{{ execution.id }}"
                commande: "Synthese des recherches du workflow {{ workflow.name }}, fenetre {{ variables.debut_iso }} a {{ variables.fin_iso }}, marge {{ consts.marge }}"
                contenu:
                  case_kibana: "{{ variables.case_id }}"
                  incident_defender: "{{ steps.read_defender.output.hits.hits[0]._source.m365_defender.incident.alert.incident_id }}"
                  execute_par: "{{ execution.executedBy }}"
                  machines: "{{ variables.machines }}"
                  comptes: "{{ variables.comptes }}"
                  ips: "{{ variables.ips }}"
                  domaines: "{{ variables.domaines }}"
                  empreintes: "{{ variables.empreintes }}"
                  verdict_socle: "{{ variables.verdict }}"
                  bilan_kits: "{{ variables.bilan_kits }}"
                  conclusion: "{{ variables.conclusion }}"
                  sources_consultees: "${{ variables.preuves | split: '§' }}"
                  rapports_case: "${{ steps.lire_rapports.output }}"
                  resultats:
                    agents_elastic: "${{ steps.agents_elastic.output }}"
                    identite_entra: "${{ steps.collect_identity_entra.output }}"
                    logons: "${{ steps.collect_logons.output }}"
                    privileges: "${{ steps.collect_privileges.output }}"
                    antiforensic: "${{ steps.collect_antiforensic.output }}"
                    forti_flux: "${{ steps.collect_forti_flux.output }}"
                    forti_vpn: "${{ steps.collect_forti_vpn.output }}"
                    cisco_ise: "${{ steps.collect_cisco_ise.output }}"

          - name: consigner_preuve
            type: cases.addComment
            with:
              case_id: "{{ variables.case_id }}"
              comment: |
                {% assign rep = steps.preserver_preuves.output %}{% if rep.data %}{% assign rep = rep.data %}{% endif %}{% assign synthese_sha = rep.sha256 | default: 'ECHEC' %}{% assign lignes = variables.preuves | split: '§' %}## Préservation des preuves
                {% if variables.preuves contains 'ECHEC' or synthese_sha == 'ECHEC' %}**ATTENTION : au moins un dépôt a échoué.** Les lignes en échec ne sont PAS préservées hors d'Elastic : relancer l'analyse ou les exporter à la main.{% else %}**Dépôts réussis : fichiers relus sur le partage SMB et identiques.**{% endif %}{% assign tronque = false %}{% for ligne in lignes %}{% assign c = ligne | split: '¦' %}{% if c[0] != blank and c[1] != c[2] %}{% assign tronque = true %}{% endif %}{% endfor %}{% if tronque %} **Attention : certaines sources ne sont copiées qu'en partie** (voir « incomplet »).{% endif %}

                Dossier : `prod/{{ variables.depot_case }}/{{ variables.depot_racine }}/`

                | Source | Trouvés | Copiés | SHA-256 |
                |---|---|---|---|
                {% for ligne in lignes %}{% assign c = ligne | split: '¦' %}{% if c[0] != blank %}| {{ c[0] }} | {{ c[1] }} | {{ c[2] }}{% if c[1] != c[2] %} **(incomplet)**{% endif %} | {% if c[3] == 'ECHEC' %}**ÉCHEC**{% elsif c[3] == 'VIDE' %}aucun évènement, pas de fichier{% else %}`{{ c[3] }}`{% endif %} |
                {% endif %}{% endfor %}| synthèse | - | - | {% if synthese_sha == 'ECHEC' %}**ÉCHEC**{% else %}`{{ synthese_sha }}`{% endif %} |

                Logs dans `logs_siem/`, empreintes et chain of custody dans `integrite/`.

                _{{ consts.preuve_max }} évènements au plus par source : codes Windows sensibles d'abord, puis les plus proches de l'alerte. [Exécution]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_
