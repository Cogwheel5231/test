name: collecte-malware
description: "Kit forensic - scénario malware : 14 questions posées au poste par osquery, preuves hachées et copiées sur le SMB, après validation humaine."
enabled: true
tags: [forensic, kit, collecte, malware]

triggers:
  - type: manual
    inputs:
      - name: case_id
        type: string
        required: true
        description: "Case qui reçoit le résultat"
      - name: hote
        type: string
        required: true
        description: "Nom du poste Windows"
      - name: fichier
        type: string
        required: false
        default: ""
        description: "Chemin complet du fichier suspect (facultatif, sans joker)"
      - name: motif
        type: string
        required: true
        description: "Question d'investigation justifiant la collecte (consignée)"
      - name: jours
        type: string
        required: false
        default: "14"
        description: "Période de recherche en jours, de 1 à 30"

consts:
  index_osquery: "logs-osquery_manager.result-*"
  journaux_bruts:
    - 'C:\Windows\System32\winevt\Logs\Security.evtx'
    - 'C:\Windows\System32\winevt\Logs\System.evtx'
    - 'C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx'
  copier_fichier: true           # false = seulement l'empreinte du fichier suspect, jamais sa copie
  copie_max_octets: 15000000
  postes_exclus: "siem-dc"

outputs:
  - name: statut
    type: string

settings:
  timeout: 73h
  max-step-size: "25mb"

steps:
  # Poste cible et agent en ligne
  - name: cible
    type: data.set
    with:
      hote_court: "{{ inputs.hote | downcase | strip | split: '.' | first }}"
      chemin_sql: >-
        {{- inputs.fichier | strip | replace: "'", "''" -}}
      a_fichier: "{% if inputs.fichier != blank %}oui{% else %}non{% endif %}"
      joker: "{% if inputs.fichier contains '*' or inputs.fichier contains '?' %}oui{% else %}non{% endif %}"
      osquery_fini: "non"
      nom_sql: >-
        {% assign antislash = '\\' %}{{ inputs.fichier | strip | split: antislash | last | downcase | replace: "'", "''" }}
      jours: "{% assign jours = inputs.jours | plus: 0 | round %}{% if jours < 1 %}1{% elsif jours > 30 %}30{% else %}{{ jours }}{% endif %}"

  - name: exclusion
    type: data.set
    with:
      exclu: "{% assign liste = consts.postes_exclus | downcase | remove: ' ' | prepend: ',' | append: ',' %}{% assign cherche = variables.hote_court | prepend: ',' | append: ',' %}{% if liste contains cherche %}oui{% else %}non{% endif %}"

  - name: poste_exclu
    type: workflow.fail
    if: "variables.exclu : oui"
    with:
      message: "{{ variables.hote_court }} est dans la liste des postes exclus : collecte interdite"
      reason: poste_exclu

  - name: joker_refuse
    type: workflow.fail
    if: "variables.joker : oui"
    with:
      message: "Le chemin du fichier contient un joker : donner le chemin exact d'un seul fichier"
      reason: joker_refuse

  - name: agent_fleet
    type: kibana.request
    with:
      method: GET
      path: /api/fleet/agents
      query:
        perPage: 5
        kuery: 'local_metadata.host.hostname : ("{{ variables.hote_court }}" or "{{ variables.hote_court | upcase }}" or {{ variables.hote_court }}.* or {{ variables.hote_court | upcase }}.*)'

  - name: agent_choisi
    type: data.set
    with:
      agent_id: "{% for agent in steps.agent_fleet.output.items %}{% if agent.status == 'online' %}{{ agent.id }}{% break %}{% endif %}{% endfor %}"

  - name: agent_flag
    type: data.set
    with:
      systeme: "{% for agent in steps.agent_fleet.output.items %}{% if agent.status == 'online' %}{% assign systeme = agent.local_metadata.os.family | append: ' ' | append: agent.local_metadata.os.platform | downcase %}{% if systeme contains 'windows' %}windows{% elsif systeme contains 'darwin' %}autre{% else %}linux{% endif %}{% break %}{% endif %}{% endfor %}"
      a_agent: "{% if variables.agent_id != blank %}oui{% else %}non{% endif %}"

  - name: agent_absent
    type: workflow.fail
    if: "variables.a_agent : non"
    with:
      message: "Aucun agent Elastic en ligne pour {{ inputs.hote }}"
      reason: agent_hors_ligne

  - name: systeme_non_gere
    type: workflow.fail
    if: "not variables.systeme : windows"
    with:
      message: "Système non pris en charge : la collecte malware est prévue pour Windows"
      reason: systeme_non_gere

  # Accord humain : rien n'est lu avant
  - name: preparer_lien
    type: data.set
    with:
      suffixe: "{{ execution.id | slice: 0, 8 }}"
      lien: "{{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions"
      case_pret: "non"

  - name: attendre_case
    type: while
    condition: "not variables.case_pret : oui"
    max-iterations:
      limit: 18
      on-limit: continue
    steps:
      - name: lire_case
        type: cases.getCase
        on-failure:
          continue: true
        with:
          case_id: "{{ inputs.case_id }}"
          include_comments: false
      - name: etat_case
        type: data.set
        with:
          case_pret: "{% assign c = steps.lire_case.output.case %}{% if c.description contains 'Analyse automatique en cours' %}non{% else %}oui{% endif %}"
      - name: pause_case
        type: wait
        if: "variables.case_pret : non"
        with:
          duration: 10s

  - name: dossier_incident
    type: data.set
    with:
      depot_case: "{% assign d = '' %}{% for t in steps.lire_case.output.case.tags %}{% if t contains 'defender-incident-' %}{% assign d = t | replace: 'defender-incident-', 'MDE-' %}{% endif %}{% endfor %}{% if d == '' %}CASE-{{ inputs.case_id | slice: 0, 8 }}{% else %}{{ d }}{% endif %}"
      depot_racine: "2_kit/malware/{{ variables.hote_court }}/{{ 'now' | date: '%Y-%m-%d_%Hh%M', 'UTC' }}-UTC_{{ variables.suffixe }}"
      description_case: "{{ steps.lire_case.output.case.description | split: '—————' | last | strip }}"
      description_lue: "{% if steps.lire_case.output.case.description != blank %}oui{% else %}non{% endif %}"

  - name: lien_en_haut
    type: cases.setDescription
    if: "variables.description_lue : oui"
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      description: |
        ## ACTION REQUISE : collecte malware sur `{{ variables.hote_court }}`

        **[CLIQUER ICI POUR RÉPONDRE]({{ variables.lien }})**

        Vrai ou faux positif, et accord pour la collecte. Sans réponse sous 72 h, rien n'est lu sur le poste.

        —————

        {{ variables.description_case }}

  - name: validation
    type: waitForInput
    timeout: 72h
    with:
      message: |
        ## Collecte malware à valider
        | | |
        |---|---|
        | Poste | **{{ inputs.hote }}** (agent {{ variables.agent_id }}) |
        | Fichier suspect | {{ inputs.fichier | default: 'aucun' }} |
        | Période | {{ variables.jours }} derniers jours |
        | Case | {{ inputs.case_id }} |
        | Motif | {{ inputs.motif }} |

        **Pourquoi** : Comment le programme malveillant est-il arrivé, a-t-il été exécuté, qu'est-ce qui le relance ?

        **Collecté** : programmes et connexions en cours, cache DNS, **historique web de tous les comptes sur la période**, programmes et archives de Téléchargements, Bureau, Public et Temp (noms et empreintes), traces d'exécution (Prefetch, UserAssist, ShimCache, Amcache), démarrage automatique, tâches, services, persistance cachée, détections de l'antivirus, effacement des journaux.

        **Non collecté** : contenu des documents, mails, mots de passe, cookies.

        **Copie du fichier suspect** : s'il est encore là (15 Mo au plus), il est copié par Elastic Defend dans une archive protégée par mot de passe (`elastic`), jamais exécutée, puis préservée avec les autres preuves.

        **Journaux .evtx complets (Security, System, PowerShell)** : copiés aussi, sauf si vous répondez `true` à « sans_journaux ». Ils contiennent l'activité de tous les comptes du poste.

        **Impact** : lecture seule, aucun script déposé. L'agent laisse quand même quelques traces (journaux, mémoire).
      schema:
        type: object
        properties:
          vrai_positif:
            type: boolean
            title: "C'est un vrai incident (vrai positif)"
          approuve:
            type: boolean
            title: "J'autorise cette collecte"
          sans_journaux:
            type: boolean
            title: "NE PAS copier les journaux Windows complets (.evtx)"
          justification:
            type: string
            title: "Justification (consignée dans le Case)"
            minLength: 10
        required: ["vrai_positif", "approuve", "justification"]

  - name: decision
    type: data.set
    with:
      approuve: "{% assign sortie_validation = steps.validation.output.response | default: steps.validation.output %}{% assign texte = sortie_validation.justification | append: '' | strip %}{% if sortie_validation.approuve != true and sortie_validation.approuve != 'true' %}non{% elsif sortie_validation.vrai_positif != true and sortie_validation.vrai_positif != 'true' %}non{% elsif texte == blank or texte contains 'your_input' %}non{% else %}oui{% endif %}"
      verdict: "{% assign sortie_validation = steps.validation.output.response | default: steps.validation.output %}{% if sortie_validation.vrai_positif == true or sortie_validation.vrai_positif == 'true' %}vrai positif{% else %}faux positif{% endif %}"
      veut_bruts: "{% assign sortie_validation = steps.validation.output.response | default: steps.validation.output %}{% if sortie_validation.sans_journaux == true or sortie_validation.sans_journaux == 'true' %}non{% else %}oui{% endif %}"
      refus_motif: "{% assign sortie_validation = steps.validation.output.response | default: steps.validation.output %}{% assign texte = sortie_validation.justification | append: '' | strip %}{% if texte == blank or texte contains 'your_input' %}justification manquante (texte d'exemple laissé) : relancer la collecte avec une vraie raison{% endif %}"
      decide_le: "{{ 'now' | date: '%Y-%m-%dT%H:%M:%SZ', 'UTC' }}"
      justification: "{% assign sortie_validation = steps.validation.output.response | default: steps.validation.output %}{{ sortie_validation.justification | default: '-' }}"
      approbateur: "{% assign qui = steps.validation.output.respondedBy %}{% if qui != blank %}{{ qui }}{% else %}non fourni par Kibana (collecte lancée par {{ execution.executedBy | default: 'inconnu' }}){% endif %}"

  - name: consigner_decision
    type: cases.addComment
    with:
      case_id: "{{ inputs.case_id }}"
      comment: |
        ## Collecte malware sur `{{ inputs.hote }}` : {% if variables.approuve == 'oui' %}autorisée{% else %}refusée{% endif %}
        | Élément | Détail |
        |---|---|
        | Qualification | {{ variables.verdict }} |
        | Décision | {{ variables.approbateur }}, le {{ 'now' | date: '%d/%m/%Y %H:%M:%S', 'Europe/Brussels' }} |
        | Justification | {{ variables.justification | strip_newlines | replace: '|', '│' }} |{% if variables.refus_motif != blank %}
        | Refus automatique | {{ variables.refus_motif }} |{% endif %}
        | Motif | {{ inputs.motif | strip_newlines | replace: '|', '│' }} |
        | Période | {{ variables.jours }} derniers jours |
        | Journaux .evtx complets | {% if variables.approuve == 'oui' %}{{ variables.veut_bruts }}{% else %}non{% endif %} |

  - name: relire_description
    type: cases.getCase
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      include_comments: false

  - name: description_actuelle
    type: data.set
    with:
      description_case: "{{ steps.relire_description.output.case.description | split: '—————' | last | strip }}"
      description_lue: "{% if steps.relire_description.output.case.description != blank %}oui{% else %}non{% endif %}"

  - name: decision_en_haut
    type: cases.setDescription
    if: "variables.description_lue : oui"
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      description: |
        ## Collecte malware sur `{{ variables.hote_court }}` : {% if variables.approuve == 'oui' %}acceptée{% else %}refusée{% endif %} ({{ variables.verdict }})

        [Exécution]({{ variables.lien }})

        —————

        {{ variables.description_case }}

  - name: tag_qualification
    type: cases.addTags
    on-failure:
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      tags: ["qualification-{{ variables.verdict | replace: ' ', '-' }}"]

  - name: deposer_decision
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
        nom: "decision.json"
        workflow: "{{ workflow.name }}"
        execution_id: "{{ execution.id }}"
        commande: "Décision de collecte malware sur {{ variables.hote_court }}"
        contenu:
          qualification: "{{ variables.verdict }}"
          collecte_autorisee: "{{ variables.approuve }}"
          journaux_evtx_complets: "{% if variables.approuve == 'oui' %}{{ variables.veut_bruts }}{% else %}non{% endif %}"
          justification: "{{ variables.justification }}"
          decide_par: "{{ variables.approbateur }}"
          decide_le: "{{ variables.decide_le }}"
          motif: "{{ inputs.motif }}"
          poste: "{{ variables.hote_court }}"
          case_kibana: "{{ inputs.case_id }}"

  - name: sortie_refus
    type: workflow.output
    if: "variables.approuve : non"
    with:
      statut: refusee

  # Questions osquery, en lecture seule
  - name: debut
    type: data.set
    with:
      debut_collecte: "{{ 'now' | date: '%Y-%m-%dT%H:%M:%SZ', 'UTC' }}"

  - name: osquery_windows
    type: kibana.request
    on-failure:
      continue: true
    with:
      method: POST
      path: /api/osquery/live_queries
      headers:
        kbn-xsrf: "true"
      body:
        agent_ids: ["{{ variables.agent_id }}"]
        case_ids: ["{{ inputs.case_id }}"]
        queries:
          - id: connexions
            query: >-
              SELECT DISTINCT p.name, p.path, s.remote_address, s.remote_port, s.state, CASE WHEN (lower(p.path) LIKE '%\users\public\%' OR lower(p.path) LIKE '%\downloads\%' OR lower(p.path) LIKE '%\temp\%' OR (lower(p.path) LIKE '%\appdata\%' AND lower(p.path) NOT LIKE '%\appdata\local\microsoft\%') OR (lower(p.path) LIKE '%\programdata\%' AND lower(p.path) NOT LIKE '%\programdata\microsoft\windows defender\%')) OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(p.path), '\{{ variables.nom_sql }}') > 0 AND lower(p.path) NOT LIKE '%\windows\system32\%' AND lower(p.path) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM process_open_sockets s LEFT JOIN processes p USING (pid) WHERE s.remote_address NOT IN ('', '0', '0.0.0.0', '127.0.0.1', '::', '::1');
            timeout: 180
          - id: processus
            query: >-
              SELECT pid, parent, name, path, cmdline, datetime(start_time, 'unixepoch') AS demarre_utc, CASE WHEN (lower(path) LIKE '%\users\public\%' OR lower(path) LIKE '%\downloads\%' OR lower(path) LIKE '%\temp\%' OR (lower(path) LIKE '%\appdata\%' AND lower(path) NOT LIKE '%\appdata\local\microsoft\%') OR (lower(path) LIKE '%\programdata\%' AND lower(path) NOT LIKE '%\programdata\microsoft\windows defender\%')) OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(path), '\{{ variables.nom_sql }}') > 0 AND lower(path) NOT LIKE '%\windows\system32\%' AND lower(path) NOT LIKE '%\windows\syswow64\%') OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(cmdline), '{{ variables.nom_sql }}') > 0 AND lower(cmdline) NOT LIKE '%\windows\system32\%' AND lower(cmdline) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM processes;
            timeout: 180
          - id: dns
            query: >-
              SELECT DISTINCT name, type, 'non' AS a_voir FROM dns_cache WHERE name NOT LIKE '%.arpa' LIMIT 500;
            timeout: 180
          - id: navigateurs
            query: >-
              SELECT datetime AS visite_utc, user AS compte, browser, profile_name, hostname, url, title, referring_url, transition_type, CASE WHEN (lower(url) LIKE '%.exe%' OR lower(url) LIKE '%.msi%' OR lower(url) LIKE '%.zip%' OR lower(url) LIKE '%.rar%' OR lower(url) LIKE '%.7z%' OR lower(url) LIKE '%.iso%' OR lower(url) LIKE '%.img%' OR lower(url) LIKE '%.hta%' OR lower(url) LIKE '%.vbs%' OR lower(url) LIKE '%.ps1%' OR lower(url) LIKE '%.scr%' OR lower(url) LIKE '%.bat%') OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(url), '{{ variables.nom_sql }}') > 0 AND lower(url) NOT LIKE '%\windows\system32\%' AND lower(url) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM elastic_browser_history WHERE timestamp > (strftime('%s', 'now') - {{ variables.jours }} * 86400) ORDER BY timestamp DESC LIMIT 3000;
            timeout: 180
          - id: telechargements
            query: >-
              SELECT f.path, f.size, datetime(f.btime, 'unixepoch') AS cree_utc, datetime(f.mtime, 'unixepoch') AS modifie_utc, h.sha256, CASE WHEN f.btime > (strftime('%s', 'now') - {{ variables.jours }} * 86400) OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(f.path), '\{{ variables.nom_sql }}') > 0 AND lower(f.path) NOT LIKE '%\windows\system32\%' AND lower(f.path) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM file f LEFT JOIN hash h ON h.path = f.path WHERE (f.path LIKE 'C:\Users\%\Downloads\%' OR f.path LIKE 'C:\Users\%\Desktop\%' OR f.path LIKE 'C:\Users\%\AppData\Local\Temp\%' OR f.path LIKE 'C:\Users\Public\%' OR f.path LIKE 'C:\Windows\Temp\%') AND f.type = 'regular' AND f.size < 209715200 AND (lower(f.path) LIKE '%.exe' OR lower(f.path) LIKE '%.dll' OR lower(f.path) LIKE '%.msi' OR lower(f.path) LIKE '%.zip' OR lower(f.path) LIKE '%.rar' OR lower(f.path) LIKE '%.7z' OR lower(f.path) LIKE '%.iso' OR lower(f.path) LIKE '%.img' OR lower(f.path) LIKE '%.hta' OR lower(f.path) LIKE '%.vbs' OR lower(f.path) LIKE '%.js' OR lower(f.path) LIKE '%.ps1' OR lower(f.path) LIKE '%.scr' OR lower(f.path) LIKE '%.bat' OR lower(f.path) LIKE '%.cmd' OR lower(f.path) LIKE '%.lnk' OR lower(f.path) LIKE '%.docm' OR lower(f.path) LIKE '%.xlsm') LIMIT 1000;
            timeout: 180
          - id: prefetch
            query: >-
              SELECT filename, datetime(last_run_time, 'unixepoch') AS derniere_utc, run_count, other_run_times, path AS fichier_prefetch, hash, CASE WHEN lower(filename) IN ('certutil.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'regsvr32.exe', 'bitsadmin.exe', 'psexec.exe', 'psexesvc.exe', 'powershell.exe', 'wevtutil.exe') OR (('{{ variables.nom_sql }}' <> '' AND instr(lower(filename), '{{ variables.nom_sql }}') > 0 AND lower(filename) NOT LIKE '%\windows\system32\%' AND lower(filename) NOT LIKE '%\windows\syswow64\%') AND upper(accessed_files) NOT LIKE '%\WINDOWS\SYSTEM32\' || upper(filename) || '%') OR upper(accessed_files) LIKE '%\USERS\PUBLIC\%' || upper(filename) || '%' THEN 'oui' ELSE 'non' END AS a_voir FROM prefetch WHERE last_run_time > (strftime('%s', 'now') - {{ variables.jours }} * 86400) ORDER BY last_run_time DESC LIMIT 1000;
            timeout: 180
          - id: userassist
            query: >-
              SELECT u.username AS compte, a.sid, a.path, a.count AS nombre, datetime(a.last_execution_time, 'unixepoch') AS derniere_utc, CASE WHEN (lower(a.path) LIKE '%\users\public\%' OR lower(a.path) LIKE '%\downloads\%' OR lower(a.path) LIKE '%\temp\%' OR (lower(a.path) LIKE '%\appdata\%' AND lower(a.path) NOT LIKE '%\appdata\local\microsoft\%') OR (lower(a.path) LIKE '%\programdata\%' AND lower(a.path) NOT LIKE '%\programdata\microsoft\windows defender\%')) OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(a.path), '\{{ variables.nom_sql }}') > 0 AND lower(a.path) NOT LIKE '%\windows\system32\%' AND lower(a.path) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM userassist a LEFT JOIN users u ON a.sid = u.uuid WHERE a.path <> '' AND a.last_execution_time > (strftime('%s', 'now') - {{ variables.jours }} * 86400) LIMIT 1000;
            timeout: 180
          - id: shimcache
            query: >-
              SELECT entry, path, datetime(modified_time, 'unixepoch') AS modifie_utc, execution_flag, CASE WHEN (lower(path) LIKE '%\users\public\%' OR lower(path) LIKE '%\downloads\%' OR lower(path) LIKE '%\temp\%' OR (lower(path) LIKE '%\appdata\%' AND lower(path) NOT LIKE '%\appdata\local\microsoft\%') OR (lower(path) LIKE '%\programdata\%' AND lower(path) NOT LIKE '%\programdata\microsoft\windows defender\%')) OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(path), '\{{ variables.nom_sql }}') > 0 AND lower(path) NOT LIKE '%\windows\system32\%' AND lower(path) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM shimcache LIMIT 2000;
            timeout: 180
          - id: amcache
            query: >-
              SELECT name, coalesce(lower_case_long_path, root_dir_path) AS chemin, publisher, version, size, file_sha1, install_date, date_time AS inscrit_utc, CASE WHEN (lower(lower_case_long_path) LIKE '%\users\public\%' OR lower(lower_case_long_path) LIKE '%\downloads\%' OR lower(lower_case_long_path) LIKE '%\temp\%' OR (lower(lower_case_long_path) LIKE '%\appdata\%' AND lower(lower_case_long_path) NOT LIKE '%\appdata\local\microsoft\%') OR (lower(lower_case_long_path) LIKE '%\programdata\%' AND lower(lower_case_long_path) NOT LIKE '%\programdata\microsoft\windows defender\%')) OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(lower_case_long_path), '\{{ variables.nom_sql }}') > 0 AND lower(lower_case_long_path) NOT LIKE '%\windows\system32\%' AND lower(lower_case_long_path) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM elastic_amcache_applications_view WHERE name IS NOT NULL AND name <> '' ORDER BY timestamp DESC LIMIT 3000;
            timeout: 180
          - id: persistance
            query: >-
              SELECT genre, nom, commande, detail, CASE WHEN lower(commande) LIKE '%\desktop.ini' THEN 'non' WHEN (lower(commande) LIKE '%\users\public\%' OR lower(commande) LIKE '%\downloads\%' OR lower(commande) LIKE '%\temp\%' OR (lower(commande) LIKE '%\appdata\%' AND lower(commande) NOT LIKE '%\appdata\local\microsoft\%') OR (lower(commande) LIKE '%\programdata\%' AND lower(commande) NOT LIKE '%\programdata\microsoft\windows defender\%')) OR ('{{ variables.nom_sql }}' <> '' AND instr(lower(commande), '\{{ variables.nom_sql }}') > 0 AND lower(commande) NOT LIKE '%\windows\system32\%' AND lower(commande) NOT LIKE '%\windows\syswow64\%') THEN 'oui' ELSE 'non' END AS a_voir FROM (SELECT 'Démarrage' AS genre, name AS nom, path AS commande, source AS detail FROM startup_items UNION ALL SELECT 'Tâche' AS genre, name AS nom, action AS commande, path AS detail FROM scheduled_tasks UNION ALL SELECT 'Service' AS genre, name AS nom, path AS commande, start_type || ' ' || status || ' ' || user_account AS detail FROM services);
            timeout: 180
          - id: cachee
            query: >-
              SELECT genre, name, valeur, CASE WHEN genre = 'WMI' OR (name = 'Shell' AND lower(valeur) <> 'explorer.exe') OR (name = 'Userinit' AND lower(valeur) NOT IN ('c:\windows\system32\userinit.exe,', 'c:\windows\system32\userinit.exe')) THEN 'oui' ELSE 'non' END AS a_voir FROM (SELECT 'WMI' AS genre, name, coalesce(command_line_template, '') || ' ' || coalesce(executable_path, '') AS valeur FROM wmi_cli_event_consumers UNION ALL SELECT 'WMI' AS genre, name, coalesce(script_file_name, '') || ' ' || coalesce(substr(script_text, 1, 300), '') AS valeur FROM wmi_script_event_consumers UNION ALL SELECT 'Winlogon' AS genre, name, data AS valeur FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' AND name IN ('Shell', 'Userinit') UNION ALL SELECT 'Lsa' AS genre, name, data AS valeur FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa' AND name IN ('Authentication Packages', 'Security Packages', 'Notification Packages'));
            timeout: 180
          - id: detections
            query: >-
              SELECT datetime, eventid, json_extract(data, '$.EventData.Threat Name') AS menace, json_extract(data, '$.EventData.Path') AS chemin, data, 'oui' AS a_voir FROM windows_eventlog WHERE channel = 'Microsoft-Windows-Windows Defender/Operational' AND eventid IN (1116, 1117) LIMIT 200;
            timeout: 180
          - id: journal_efface
            query: >-
              SELECT datetime, eventid, channel, json_extract(data, '$.UserData.LogFileCleared.SubjectUserName') AS compte, data, 'oui' AS a_voir FROM windows_eventlog WHERE channel = 'Security' AND eventid = 1102 UNION ALL SELECT datetime, eventid, channel, json_extract(data, '$.UserData.LogFileCleared.SubjectUserName') AS compte, data, 'oui' AS a_voir FROM windows_eventlog WHERE channel = 'System' AND eventid = 104;
            timeout: 180
          - id: fichier
            query: >-
              SELECT f.path, f.size, datetime(f.btime, 'unixepoch') AS cree_utc, datetime(f.mtime, 'unixepoch') AS modifie_utc, h.sha256, 'oui' AS a_voir FROM file f JOIN hash h USING (path) WHERE f.path = '{{ variables.chemin_sql }}';
            timeout: 180

  - name: osquery_ids
    type: data.set
    with:
      osquery_id: "{{ steps.osquery_windows.output.data.action_id }}"
      i_connexions: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'connexions' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_processus: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'processus' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_dns: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'dns' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_navigateurs: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'navigateurs' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_telechargements: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'telechargements' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_prefetch: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'prefetch' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_userassist: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'userassist' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_shimcache: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'shimcache' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_amcache: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'amcache' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_persistance: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'persistance' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_cachee: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'cachee' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_detections: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'detections' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_journal_efface: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'journal_efface' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      i_fichier: "{% for requete in steps.osquery_windows.output.data.queries %}{% if requete.id == 'fichier' %}{{ requete.action_id }}{% endif %}{% endfor %}"
      a_osquery: "{% if steps.osquery_windows.output.data.action_id != blank %}oui{% else %}non{% endif %}"

  - name: attendre_osquery
    type: while
    condition: "variables.a_osquery : oui and not variables.osquery_fini : oui"
    max-iterations:
      limit: 36
      on-limit: continue
    steps:
      - name: pause_osquery
        type: wait
        if: "variables.a_osquery : oui"
        with:
          duration: 10s
      - name: statut_osquery
        type: kibana.request
        if: "variables.a_osquery : oui"
        on-failure:
          continue: true
        with:
          method: GET
          path: "/api/osquery/live_queries/{{ variables.osquery_id }}"
          headers:
            kbn-xsrf: "true"
      - name: maj_osquery
        type: data.set
        with:
          osquery_fini: "{% if steps.statut_osquery.output.data.status == 'completed' %}oui{% else %}non{% endif %}"

  - name: indexation
    type: wait
    if: "variables.a_osquery : oui"
    with:
      duration: 10s

  - name: r_connexions
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_connexions }}" }

  - name: r_processus
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_processus }}" }

  - name: r_dns
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_dns }}" }

  - name: r_navigateurs
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_navigateurs }}" }

  - name: r_telechargements
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_telechargements }}" }

  - name: r_prefetch
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_prefetch }}" }

  - name: r_userassist
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_userassist }}" }

  - name: r_shimcache
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_shimcache }}" }

  - name: r_amcache
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_amcache }}" }

  - name: r_persistance
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_persistance }}" }

  - name: r_cachee
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_cachee }}" }

  - name: r_detections
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_detections }}" }

  - name: r_journal_efface
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_journal_efface }}" }

  - name: r_fichier
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: "{{ consts.index_osquery }}"
      size: 3000
      track_total_hits: true
      _source: ["@timestamp", "action_id", "osquery"]
      query:
        bool:
          filter:
            - term: { action_id: "{{ variables.i_fichier }}" }

  - name: r_erreurs
    type: elasticsearch.search
    if: "variables.a_osquery : oui"
    on-failure:
      continue: true
    with:
      index: ".logs-osquery_manager.action.responses*,logs-osquery_manager.action.responses*"
      ignore_unavailable: true
      size: 100
      _source: ["@timestamp", "action_id", "error"]
      query:
        bool:
          filter:
            - terms: { action_id: "${{ steps.osquery_windows.output.data.queries | map: 'action_id' }}" }
            - exists: { field: "error" }

  # Copie du fichier suspect
  - name: copie_prevue
    type: data.set
    with:
      copie_chemin: "{% assign sortie_r_fichier = steps.r_fichier.output.hits.hits[0]._source.osquery %}{% if consts.copier_fichier == true and inputs.fichier != blank and sortie_r_fichier.path != blank %}{{ sortie_r_fichier.path }}{% endif %}"
      copie_taille: "{{ steps.r_fichier.output.hits.hits[0]._source.osquery.size | default: 0 }}"
      copie_sha_osquery: "{{ steps.r_fichier.output.hits.hits[0]._source.osquery.sha256 }}"

  - name: copie_flag
    type: data.set
    with:
      a_copie: "{% assign nombre = variables.copie_taille | plus: 0 %}{% if variables.copie_chemin != blank and nombre <= consts.copie_max_octets %}oui{% else %}non{% endif %}"
      copie_motif: "{% assign nombre = variables.copie_taille | plus: 0 %}{% if consts.copier_fichier != true %}copie désactivée (copier_fichier: false){% elsif inputs.fichier == blank %}aucun fichier indiqué{% elsif variables.copie_chemin == blank %}fichier absent du poste (ou question en échec){% elsif nombre > consts.copie_max_octets %}fichier trop gros ({{ nombre }} octets) : copie à faire à la main{% endif %}"

  - name: copie_demande
    type: kibana.request
    if: "variables.a_copie : oui"
    on-failure:
      continue: true
    with:
      method: POST
      path: /api/endpoint/action/get_file
      headers:
        kbn-xsrf: "true"
      body:
        endpoint_ids: ["{{ variables.agent_id }}"]
        case_ids: ["{{ inputs.case_id }}"]
        parameters:
          path: "{{ variables.copie_chemin }}"
        comment: "Kit forensic, copie du fichier suspect, exécution {{ execution.id }}, autorisée par {{ variables.approbateur }}"

  - name: copie_ids
    type: data.set
    with:
      copie_action: "{{ steps.copie_demande.output.data.id }}"
      copie_fichier_id: "{{ steps.copie_demande.output.data.id }}.{{ variables.agent_id }}"
      a_copie_action: "{% if steps.copie_demande.output.data.id != blank %}oui{% else %}non{% endif %}"
      copie_finie: "non"

  - name: attendre_copie
    type: while
    if: "variables.a_copie_action : oui"
    condition: "variables.a_copie_action : oui and not variables.copie_finie : oui"
    max-iterations:
      limit: 30
      on-limit: continue
    steps:
      - name: pause_copie
        type: wait
        with:
          duration: 10s
      - name: copie_etat
        type: kibana.request
        on-failure:
          retry:
            max-attempts: 3
            delay: 10s
          continue: true
        with:
          method: GET
          path: "/api/endpoint/action/{{ variables.copie_action }}"
      - name: maj_copie
        type: data.set
        with:
          copie_finie: "{% if steps.copie_etat.output.data.isCompleted == true %}oui{% else %}non{% endif %}"

  - name: copie_meta
    type: elasticsearch.search
    if: "variables.copie_finie : oui"
    on-failure:
      continue: true
    with:
      index: ".fleet-fileds-fromhost-meta-endpoint"
      size: 1
      query:
        ids:
          values: ["{{ variables.copie_fichier_id }}"]

  - name: copie_donnees
    type: elasticsearch.search
    if: "variables.copie_finie : oui"
    on-failure:
      continue: true
    with:
      index: ".fleet-fileds-fromhost-data-endpoint"
      size: 10
      track_total_hits: true
      query:
        term:
          bid: "{{ variables.copie_fichier_id }}"

  - name: copie_bilan
    type: data.set
    with:
      copie_zip: "{{ steps.copie_meta.output.hits.hits[0]._source.file.size | default: 0 }}"
      copie_morceaux: "{{ steps.copie_donnees.output.hits.total.value | default: 0 }}"
      copie_etat_final: >-
        {%- assign sortie_copie_etat = steps.copie_etat.output.data -%}{%- assign sortie_copie_meta = steps.copie_meta.output.hits.hits[0]._source.file -%}{%- assign nb_morceaux_lus = steps.copie_donnees.output.hits.hits | size -%}{%- assign nb_attendus = steps.copie_donnees.output.hits.total.value | default: 0 -%}
        {%- if variables.a_copie == 'non' -%}non faite{%- elsif variables.a_copie_action == 'non' -%}refusée par Kibana{%- elsif variables.copie_finie != 'oui' -%}pas terminée en 5 min{%- elsif sortie_copie_etat.wasSuccessful != true -%}échec sur le poste{%- elsif sortie_copie_meta.Status != 'READY' -%}archive incomplète ({{ sortie_copie_meta.Status | default: 'introuvable' }}){%- elsif nb_morceaux_lus == 0 or nb_morceaux_lus != nb_attendus -%}morceaux manquants ({{ nb_morceaux_lus }} sur {{ nb_attendus }}){%- else -%}copiée{%- endif -%}

  # Rapport dans le Case
  - name: bilan
    type: data.set
    with:
      n_connexions: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'connexions' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_connexions.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_connexions: "{% assign nombre = 0 %}{% for doc in steps.r_connexions.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_processus: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'processus' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_processus.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_processus: "{% assign nombre = 0 %}{% for doc in steps.r_processus.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_dns: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'dns' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_dns.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_dns: "{% assign nombre = 0 %}{% for doc in steps.r_dns.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_navigateurs: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'navigateurs' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_navigateurs.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_navigateurs: "{% assign nombre = 0 %}{% for doc in steps.r_navigateurs.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_telechargements: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'telechargements' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_telechargements.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_telechargements: "{% assign nombre = 0 %}{% for doc in steps.r_telechargements.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_prefetch: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'prefetch' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_prefetch.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_prefetch: "{% assign nombre = 0 %}{% for doc in steps.r_prefetch.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_userassist: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'userassist' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_userassist.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_userassist: "{% assign nombre = 0 %}{% for doc in steps.r_userassist.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_shimcache: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'shimcache' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_shimcache.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_shimcache: "{% assign nombre = 0 %}{% for doc in steps.r_shimcache.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_amcache: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'amcache' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_amcache.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_amcache: "{% assign nombre = 0 %}{% for doc in steps.r_amcache.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_persistance: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'persistance' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_persistance.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_persistance: "{% assign nombre = 0 %}{% for doc in steps.r_persistance.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_cachee: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'cachee' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_cachee.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_cachee: "{% assign nombre = 0 %}{% for doc in steps.r_cachee.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_detections: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'detections' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_detections.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_detections: "{% assign nombre = 0 %}{% for doc in steps.r_detections.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_journal_efface: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'journal_efface' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_journal_efface.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_journal_efface: "{% assign nombre = 0 %}{% for doc in steps.r_journal_efface.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"
      n_fichier: "{% assign etat = 'sans_reponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.id == 'fichier' %}{% if requete.failed > 0 %}{% assign etat = 'echec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{% if etat == 'ok' and steps.r_fichier.error %}{% assign etat = 'illisible' %}{% endif %}{{ etat }}"
      v_fichier: "{% assign nombre = 0 %}{% for doc in steps.r_fichier.output.hits.hits %}{% if doc._source.osquery.a_voir == 'oui' %}{% assign nombre = nombre | plus: 1 %}{% endif %}{% endfor %}{{ nombre }}"

  - name: compter_echecs
    type: data.set
    with:
      nb_questions_echec: "{% assign nb_echecs = 0 %}{% if variables.n_connexions != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_processus != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_dns != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_navigateurs != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_telechargements != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_prefetch != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_userassist != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_shimcache != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_amcache != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_persistance != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_cachee != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_detections != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_journal_efface != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{% if variables.n_fichier != 'ok' %}{% assign nb_echecs = nb_echecs | plus: 1 %}{% endif %}{{ nb_echecs }}"

  - name: rapport
    type: cases.addComment
    on-failure:
      fallback:
        - name: rapport_court
          type: cases.addComment
          with:
            case_id: "{{ inputs.case_id }}"
            comment: |
              ## Résultat de la collecte malware : `{{ inputs.hote }}` (détail refusé par Kibana, sans doute trop long)
              | Question | État | À examiner |
              |---|---|---|
              | connexions | {{ variables.n_connexions }} | {{ variables.v_connexions }} |
              | processus | {{ variables.n_processus }} | {{ variables.v_processus }} |
              | dns | {{ variables.n_dns }} | {{ variables.v_dns }} |
              | navigateurs | {{ variables.n_navigateurs }} | {{ variables.v_navigateurs }} |
              | telechargements | {{ variables.n_telechargements }} | {{ variables.v_telechargements }} |
              | prefetch | {{ variables.n_prefetch }} | {{ variables.v_prefetch }} |
              | userassist | {{ variables.n_userassist }} | {{ variables.v_userassist }} |
              | shimcache | {{ variables.n_shimcache }} | {{ variables.v_shimcache }} |
              | amcache | {{ variables.n_amcache }} | {{ variables.v_amcache }} |
              | persistance | {{ variables.n_persistance }} | {{ variables.v_persistance }} |
              | cachee | {{ variables.n_cachee }} | {{ variables.v_cachee }} |
              | detections | {{ variables.n_detections }} | {{ variables.v_detections }} |
              | journal_efface | {{ variables.n_journal_efface }} | {{ variables.v_journal_efface }} |
              | fichier | {{ variables.n_fichier }} | {{ variables.v_fichier }} |

              Copie du fichier suspect : {{ variables.copie_etat_final }}. _[Exécution]({{ variables.lien }})_
      continue: true
    with:
      case_id: "{{ inputs.case_id }}"
      comment: |
        ## Résultat de la collecte malware : `{{ inputs.hote }}`
        {% if variables.a_osquery == 'non' %}**Non concluant** : osquery n'a pas accepté la demande.{% elsif variables.osquery_fini == 'non' %}**Incomplet** : toutes les réponses ne sont pas arrivées dans le délai.{% else %}{% assign nb_echecs = variables.nb_questions_echec | plus: 0 %}{% if nb_echecs == 0 %}Le poste a répondu aux 14 questions.{% else %}**{{ nb_echecs }} question(s) sans réponse exploitable**, notée(s) « non concluant ».{% endif %}{% endif %}

        | Constat | Résultat |
        |---|---|{% if inputs.fichier != blank %}
        | Fichier suspect | {% if variables.n_fichier != 'ok' %}non concluant{% elsif steps.r_fichier.output.hits.total.value > 0 %}**présent sur le poste**{% else %}absent du poste au moment de la collecte{% endif %} |{% endif %}
        | Programme suspect en cours | {% if variables.n_processus != 'ok' %}non concluant{% elsif variables.v_processus != '0' and variables.v_processus != 0 %}**{{ variables.v_processus }} à examiner**{% else %}aucun vu{% endif %} |
        | Relance automatique | {% if variables.n_persistance != 'ok' %}non concluant{% elsif variables.v_persistance != '0' and variables.v_persistance != 0 %}**{{ variables.v_persistance }} à examiner**{% else %}aucune suspecte vue{% endif %} |
        | Effacement de journaux | {% if variables.n_journal_efface != 'ok' %}non concluant{% elsif variables.v_journal_efface != '0' and variables.v_journal_efface != 0 %}**{{ variables.v_journal_efface }} trouvé(s)**{% else %}aucune trace dans les journaux actuels du poste{% endif %} |

        | N° | Question | Réponse | À examiner |
        |---|---|---|---|
        | 1 | Avec qui le poste communique-t-il maintenant ? | {% if variables.n_connexions == 'ok' %}{% if steps.r_connexions.output.hits.total.value > 0 %}{{ steps.r_connexions.output.hits.total.value }} ligne(s){% if steps.r_connexions.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_connexions == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_connexions %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_connexions == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_connexions != '0' and variables.v_connexions != 0 %}**{{ variables.v_connexions }}**{% else %}-{% endif %} |
        | 2 | Le programme suspect tourne-t-il encore ? | {% if variables.n_processus == 'ok' %}{% if steps.r_processus.output.hits.total.value > 0 %}{{ steps.r_processus.output.hits.total.value }} ligne(s){% if steps.r_processus.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_processus == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_processus %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_processus == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_processus != '0' and variables.v_processus != 0 %}**{{ variables.v_processus }}**{% else %}-{% endif %} |
        | 3 | Quels noms le poste vient-il de demander au DNS ? | {% if variables.n_dns == 'ok' %}{% if steps.r_dns.output.hits.total.value > 0 %}{{ steps.r_dns.output.hits.total.value }} ligne(s){% if steps.r_dns.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_dns == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_dns %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_dns == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_dns != '0' and variables.v_dns != 0 %}**{{ variables.v_dns }}**{% else %}-{% endif %} |
        | 4 | D'où vient le fichier ? (historique web) | {% if variables.n_navigateurs == 'ok' %}{% if steps.r_navigateurs.output.hits.total.value > 0 %}{{ steps.r_navigateurs.output.hits.total.value }} ligne(s){% if steps.r_navigateurs.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_navigateurs == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_navigateurs %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_navigateurs == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_navigateurs != '0' and variables.v_navigateurs != 0 %}**{{ variables.v_navigateurs }}**{% else %}-{% endif %} |
        | 5 | Quels programmes et archives sont dans Téléchargements, Public et Temp ? | {% if variables.n_telechargements == 'ok' %}{% if steps.r_telechargements.output.hits.total.value > 0 %}{{ steps.r_telechargements.output.hits.total.value }} ligne(s){% if steps.r_telechargements.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_telechargements == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_telechargements %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_telechargements == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_telechargements != '0' and variables.v_telechargements != 0 %}**{{ variables.v_telechargements }}**{% else %}-{% endif %} |
        | 6 | Qu'est-ce qui a été exécuté ? (Prefetch) | {% if variables.n_prefetch == 'ok' %}{% if steps.r_prefetch.output.hits.total.value > 0 %}{{ steps.r_prefetch.output.hits.total.value }} ligne(s){% if steps.r_prefetch.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_prefetch == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_prefetch %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_prefetch == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_prefetch != '0' and variables.v_prefetch != 0 %}**{{ variables.v_prefetch }}**{% else %}-{% endif %} |
        | 7 | Qui a double-cliqué sur quoi ? (UserAssist) | {% if variables.n_userassist == 'ok' %}{% if steps.r_userassist.output.hits.total.value > 0 %}{{ steps.r_userassist.output.hits.total.value }} ligne(s){% if steps.r_userassist.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_userassist == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_userassist %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_userassist == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_userassist != '0' and variables.v_userassist != 0 %}**{{ variables.v_userassist }}**{% else %}-{% endif %} |
        | 8 | Quels programmes Windows a-t-il rencontrés ? (ShimCache) | {% if variables.n_shimcache == 'ok' %}{% if steps.r_shimcache.output.hits.total.value > 0 %}{{ steps.r_shimcache.output.hits.total.value }} ligne(s){% if steps.r_shimcache.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_shimcache == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_shimcache %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_shimcache == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_shimcache != '0' and variables.v_shimcache != 0 %}**{{ variables.v_shimcache }}**{% else %}-{% endif %} |
        | 9 | Quels programmes ont été inventoriés, avec quelle empreinte ? (Amcache) | {% if variables.n_amcache == 'ok' %}{% if steps.r_amcache.output.hits.total.value > 0 %}{{ steps.r_amcache.output.hits.total.value }} ligne(s){% if steps.r_amcache.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_amcache == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_amcache %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_amcache == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_amcache != '0' and variables.v_amcache != 0 %}**{{ variables.v_amcache }}**{% else %}-{% endif %} |
        | 10 | Qu'est-ce qui le relance ? (démarrage, tâches, services) | {% if variables.n_persistance == 'ok' %}{% if steps.r_persistance.output.hits.total.value > 0 %}{{ steps.r_persistance.output.hits.total.value }} ligne(s){% if steps.r_persistance.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_persistance == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_persistance %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_persistance == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_persistance != '0' and variables.v_persistance != 0 %}**{{ variables.v_persistance }}**{% else %}-{% endif %} |
        | 11 | Y a-t-il une persistance cachée ? (WMI, Winlogon, Lsa) | {% if variables.n_cachee == 'ok' %}{% if steps.r_cachee.output.hits.total.value > 0 %}{{ steps.r_cachee.output.hits.total.value }} ligne(s){% if steps.r_cachee.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_cachee == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_cachee %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_cachee == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_cachee != '0' and variables.v_cachee != 0 %}**{{ variables.v_cachee }}**{% else %}-{% endif %} |
        | 12 | Qu'a vu l'antivirus de Windows ? | {% if variables.n_detections == 'ok' %}{% if steps.r_detections.output.hits.total.value > 0 %}{{ steps.r_detections.output.hits.total.value }} ligne(s){% if steps.r_detections.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_detections == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_detections %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_detections == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_detections != '0' and variables.v_detections != 0 %}**{{ variables.v_detections }}**{% else %}-{% endif %} |
        | 13 | Les traces ont-elles été effacées ? | {% if variables.n_journal_efface == 'ok' %}{% if steps.r_journal_efface.output.hits.total.value > 0 %}{{ steps.r_journal_efface.output.hits.total.value }} ligne(s){% if steps.r_journal_efface.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_journal_efface == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_journal_efface %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_journal_efface == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %} | {% if variables.v_journal_efface != '0' and variables.v_journal_efface != 0 %}**{{ variables.v_journal_efface }}**{% else %}-{% endif %} |
        | 14 | Le fichier suspect est-il encore là ? | {% if inputs.fichier == blank %}question non posée (aucun fichier indiqué){% else %}{% if variables.n_fichier == 'ok' %}{% if steps.r_fichier.output.hits.total.value > 0 %}{{ steps.r_fichier.output.hits.total.value }} ligne(s){% if steps.r_fichier.output.hits.total.value > 3000 %}, **3000 conservées**{% endif %}{% else %}aucun résultat{% endif %}{% elsif variables.n_fichier == 'echec' %}**non concluant** : requête en échec{% for doc in steps.r_erreurs.output.hits.hits %}{% if doc._source.action_id == variables.i_fichier %} (`{{ doc._source.error | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 140 }}`){% break %}{% endif %}{% endfor %}{% elsif variables.n_fichier == 'illisible' %}**non concluant** : réponse illisible{% else %}**non concluant** : pas de réponse{% endif %}{% endif %} | {% if variables.v_fichier != '0' and variables.v_fichier != 0 %}**{{ variables.v_fichier }}**{% else %}-{% endif %} |
        
        **Copie du fichier suspect : {{ variables.copie_etat_final }}**{% if variables.copie_motif != blank %} ({{ variables.copie_motif }}){% endif %}{% if variables.copie_etat_final == 'copiée' %}{% assign sorties_copie = steps.copie_etat.output.data.outputs %}{% assign candidat = sorties_copie[variables.agent_id].content.contents[0] %}

        | Élément | Valeur |
        |---|---|
        | Fichier | `{{ candidat.path | default: variables.copie_chemin | strip_newlines | replace: '|', '│' | replace: '`', "'" }}` ({{ candidat.size }} octets) |
        | SHA-256 calculé par Elastic Defend sur le poste | `{{ candidat.sha256 }}` |
        | SHA-256 lu par osquery | `{{ variables.copie_sha_osquery | default: '-' }}` : {% if candidat.sha256 == variables.copie_sha_osquery %}**identique**{% else %}**DIFFÉRENT, à vérifier**{% endif %} |
        | Dates sur le poste (UTC) | créé {{ candidat.created | default: '-' }}, modifié {{ candidat.mtime | default: '-' }} |
        | Archive | zip de {{ variables.copie_zip }} octets en {{ variables.copie_morceaux }} morceau(x), mot de passe `elastic`, **à n'ouvrir que dans un environnement d'analyse isolé** |
        | Action Elastic Defend | `{{ variables.copie_action }}` (visible dans l'historique des actions de réponse) |{% endif %}

        _Heures en UTC._

        {% if variables.v_connexions != '0' and variables.v_connexions != 0 %}### Avec qui le poste communique-t-il maintenant ?
        | Programme | Adresse | Port | État |
        |---|---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_connexions.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| `{{ ligne.path | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | {{ ligne.remote_address | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.remote_port | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.state | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} |
        {% endif %}{% endfor %}{% if variables.v_connexions > 12 %}
        12 montrées sur {{ variables.v_connexions }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_processus != '0' and variables.v_processus != 0 %}### Le programme suspect tourne-t-il encore ?
        | Programme | PID | Commande | Démarré (UTC) |
        |---|---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_processus.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| `{{ ligne.path | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | {{ ligne.pid | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.cmdline | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | {{ ligne.demarre_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} |
        {% endif %}{% endfor %}{% if variables.v_processus > 12 %}
        12 montrées sur {{ variables.v_processus }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_navigateurs != '0' and variables.v_navigateurs != 0 %}### D'où vient le fichier ? (historique web)
        | Visite (UTC) | Compte | Navigateur | Adresse |
        |---|---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_navigateurs.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.visite_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.compte | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.browser | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.url | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_navigateurs > 12 %}
        12 montrées sur {{ variables.v_navigateurs }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_telechargements != '0' and variables.v_telechargements != 0 %}### Quels programmes et archives sont dans Téléchargements, Public et Temp ?
        | Créé (UTC) | Fichier | SHA-256 |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_telechargements.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.cree_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.path | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | `{{ ligne.sha256 | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_telechargements > 12 %}
        12 montrées sur {{ variables.v_telechargements }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_prefetch != '0' and variables.v_prefetch != 0 %}### Qu'est-ce qui a été exécuté ? (Prefetch)
        | Dernière exécution (UTC) | Programme | Nombre |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_prefetch.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.derniere_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.filename | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | {{ ligne.run_count | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} |
        {% endif %}{% endfor %}{% if variables.v_prefetch > 12 %}
        12 montrées sur {{ variables.v_prefetch }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_userassist != '0' and variables.v_userassist != 0 %}### Qui a double-cliqué sur quoi ? (UserAssist)
        | Dernière exécution (UTC) | Compte | Programme | Nombre |
        |---|---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_userassist.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.derniere_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.compte | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.path | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | {{ ligne.nombre | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} |
        {% endif %}{% endfor %}{% if variables.v_userassist > 12 %}
        12 montrées sur {{ variables.v_userassist }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_shimcache != '0' and variables.v_shimcache != 0 %}### Quels programmes Windows a-t-il rencontrés ? (ShimCache)
        | Fichier modifié (UTC) | Programme |
        |---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_shimcache.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.modifie_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.path | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_shimcache > 12 %}
        12 montrées sur {{ variables.v_shimcache }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_amcache != '0' and variables.v_amcache != 0 %}### Quels programmes ont été inventoriés, avec quelle empreinte ? (Amcache)
        | Inscrit (UTC) | Programme | SHA-1 |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_amcache.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.inscrit_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.chemin | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | `{{ ligne.file_sha1 | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_amcache > 12 %}
        12 montrées sur {{ variables.v_amcache }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_persistance != '0' and variables.v_persistance != 0 %}### Qu'est-ce qui le relance ? (démarrage, tâches, services)
        | Type | Nom | Commande |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_persistance.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.genre | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.nom | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.commande | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_persistance > 12 %}
        12 montrées sur {{ variables.v_persistance }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_cachee != '0' and variables.v_cachee != 0 %}### Y a-t-il une persistance cachée ? (WMI, Winlogon, Lsa)
        | Type | Nom | Valeur |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_cachee.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.genre | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.name | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.valeur | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_cachee > 12 %}
        12 montrées sur {{ variables.v_cachee }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_detections != '0' and variables.v_detections != 0 %}### Qu'a vu l'antivirus de Windows ?
        | Heure (UTC) | Menace | Fichier |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_detections.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.datetime | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.menace | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.chemin | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_detections > 12 %}
        12 montrées sur {{ variables.v_detections }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_journal_efface != '0' and variables.v_journal_efface != 0 %}### Les traces ont-elles été effacées ?
        | Heure (UTC) | Journal | Par |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_journal_efface.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.datetime | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.channel | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | {{ ligne.compte | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} |
        {% endif %}{% endfor %}{% if variables.v_journal_efface > 12 %}
        12 montrées sur {{ variables.v_journal_efface }}, toutes dans la preuve.
        {% endif %}
        {% endif %}{% if variables.v_fichier != '0' and variables.v_fichier != 0 %}### Le fichier suspect est-il encore là ?
        | Créé (UTC) | Fichier | SHA-256 |
        |---|---|---|
        {% assign nombre = 0 %}{% for doc in steps.r_fichier.output.hits.hits %}{% assign ligne = doc._source.osquery %}{% if ligne.a_voir == 'oui' and nombre < 12 %}{% assign nombre = nombre | plus: 1 %}| {{ ligne.cree_utc | default: '-' | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }} | `{{ ligne.path | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` | `{{ ligne.sha256 | strip_newlines | replace: '|', '│' | replace: '`', "'" | truncate: 160 }}` |
        {% endif %}{% endfor %}{% if variables.v_fichier > 12 %}
        12 montrées sur {{ variables.v_fichier }}, toutes dans la preuve.
        {% endif %}
        {% endif %}
        _[Exécution]({{ kibanaUrl }}/app/workflows/{{ workflow.id }}?executionId={{ execution.id }}&tab=executions)_

  # Dépôt des preuves sur le SMB
  - name: preparer_preuves
    type: data.set
    with:
      preuves: ""
      j_demandes: ""

  - name: preserver_questions
    type: foreach
    if: "variables.a_osquery : oui"
    foreach: "${{ steps.osquery_windows.output.data.queries }}"
    iteration-on-failure:
      continue: true
    steps:
      - name: question
        type: data.set
        with:
          q_nom: "{{ foreach.item.id }}"
          q_etat: "{% assign etat = 'sans réponse' %}{% for requete in steps.statut_osquery.output.data.queries %}{% if requete.action_id == foreach.item.action_id %}{% if requete.failed > 0 %}{% assign etat = 'requête en échec' %}{% elsif requete.successful > 0 %}{% assign etat = 'ok' %}{% endif %}{% endif %}{% endfor %}{{ etat }}"

      - name: lire_reponses
        type: elasticsearch.search
        on-failure:
          continue: true
        with:
          index: "{{ consts.index_osquery }}"
          size: 3000
          track_total_hits: true
          query:
            bool:
              filter:
                - term: { action_id: "{{ foreach.item.action_id }}" }

      - name: deposer_question
        type: http
        if: "steps.lire_reponses.output.hits.total.value > 0"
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
            dossier: "{{ variables.depot_racine }}/1_lecture"
            nom: "{{ variables.q_nom }}.json"
            workflow: "{{ workflow.name }}"
            execution_id: "{{ execution.id }}"
            commande: "${{ foreach.item.query }}"
            requete:
              outil: "osquery, via Elastic Agent"
              agent_id: "{{ variables.agent_id }}"
              action_id: "{{ foreach.item.action_id }}"
              autorise_par: "{{ variables.approbateur }}"
            contenu: "${{ steps.lire_reponses.output }}"

      - name: noter_question
        type: data.set
        with:
          preuves: "{% assign rep = steps.deposer_question.output %}{% if rep.data %}{% assign rep = rep.data %}{% endif %}{% assign attendu = '/' | append: variables.q_nom | append: '.json' %}{% assign total = steps.lire_reponses.output.hits.total.value | default: 0 %}{{ variables.preuves }}{{ variables.q_nom }}¦{{ total }}¦{{ steps.lire_reponses.output.hits.hits | size }}¦{% if steps.lire_reponses.error %}ECHEC{% elsif total > 0 %}{% if rep.chemin contains attendu and rep.statut == 'ok' %}{{ rep.sha256 }}{% else %}ECHEC{% endif %}{% elsif variables.q_etat == 'ok' %}VIDE{% else %}NON CONCLUANT{% endif %}§"

  - name: copie_a_deposer
    type: data.set
    with:
      depot_copie: "{% if variables.copie_etat_final == 'copiée' %}oui{% else %}non{% endif %}"

  - name: deposer_copie
    type: http
    if: "variables.depot_copie : oui"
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
        dossier: "{{ variables.depot_racine }}/2_fichiers_copies"
        nom: "fichier_suspect.json"
        workflow: "{{ workflow.name }}"
        execution_id: "{{ execution.id }}"
        commande: "Elastic Defend get-file : {{ variables.copie_chemin }}"
        requete:
          action_id: "{{ variables.copie_action }}"
        contenu:
          chemin: "{{ variables.copie_chemin }}"
          sha256_osquery: "{{ variables.copie_sha_osquery }}"
          mot_de_passe_zip: "elastic (archive protégée par Elastic Defend pour éviter toute exécution)"
          reconstitution: "trier les morceaux par le numéro qui termine leur _id, décoder data (base64), concaténer : le SHA-256 de chaque morceau doit valoir sha2, la taille totale file.size"
          action: "${{ steps.copie_etat.output.data }}"
          archive: "${{ steps.copie_meta.output.hits.hits }}"
          morceaux: "${{ steps.copie_donnees.output.hits.hits }}"

  - name: noter_copie
    type: data.set
    if: "variables.depot_copie : oui"
    with:
      preuves: "{% assign rep = steps.deposer_copie.output %}{% if rep.data %}{% assign rep = rep.data %}{% endif %}{{ variables.preuves }}fichier_copie¦1¦1¦{% if rep.statut == 'ok' and rep.sha256 != blank %}{{ rep.sha256 }}{% else %}ECHEC{% endif %}§"

  # Journaux .evtx complets
  - name: copier_journaux
    type: foreach
    if: "variables.veut_bruts : oui"
    foreach: "${{ consts.journaux_bruts }}"
    iteration-on-failure:
      continue: true
    steps:
      - name: journal
        type: data.set
        with:
          j_nom: "{{ foreach.item | split: 'Logs' | last | slice: 1, 200 | replace: '%4', '-' }}"
          j_demandes: "{{ variables.j_demandes | default: '' }}{{ foreach.item | split: 'Logs' | last | slice: 1, 200 | replace: '%4', '-' }}¦"
          j_fini: "non"
          j_deposes: "0"
          j_erreur: ""

      - name: demander_journal
        type: kibana.request
        on-failure:
          continue: true
        with:
          method: POST
          path: /api/endpoint/action/get_file
          headers:
            kbn-xsrf: "true"
          body:
            agent_type: endpoint
            endpoint_ids: ["{{ variables.agent_id }}"]
            comment: "{{ variables.depot_case }} : {{ variables.j_nom }}, autorisé par {{ variables.approbateur }}"
            parameters:
              path: "${{ foreach.item }}"

      - name: journal_action
        type: data.set
        with:
          j_action: "{{ steps.demander_journal.output.data.id | default: 'aucune' }}"
          j_fini: "{% if steps.demander_journal.output.data.id %}non{% else %}refusé{% endif %}"
          j_erreur: "{% unless steps.demander_journal.output.data.id %}{{ steps.demander_journal.error.message | default: 'pas de réponse' | strip_newlines | replace: '|', ' ' | replace: '¦', ' ' | replace: '§', ' ' | truncate: 160 }}{% endunless %}"

      - name: attendre_journal
        type: while
        if: "variables.j_fini : non"
        condition: "variables.j_fini : non"
        max-iterations:
          limit: 90
          on-limit: continue
        steps:
          - name: pause_journal
            type: wait
            with:
              duration: 10s
          - name: etat_journal
            type: kibana.request
            on-failure:
              retry:
                max-attempts: 3
                delay: 10s
              continue: true
            with:
              method: GET
              path: "/api/endpoint/action/{{ steps.demander_journal.output.data.id }}"
          - name: maj_journal
            type: data.set
            with:
              j_fini: "{% assign d = steps.etat_journal.output.data %}{% if d.id == steps.demander_journal.output.data.id and d.isCompleted == true %}{% if d.wasSuccessful == true %}oui{% else %}échec{% endif %}{% else %}non{% endif %}"

      - name: liste_morceaux
        type: elasticsearch.search
        if: "variables.j_fini : oui"
        on-failure:
          continue: true
        with:
          index: ".fleet-fileds-fromhost-data-endpoint"
          size: 100
          track_total_hits: true
          _source: ["sha2", "last"]
          query:
            term:
              bid: "{{ steps.demander_journal.output.data.id }}.{{ variables.agent_id }}"

      - name: deposer_morceaux
        type: foreach
        if: "variables.j_fini : oui and steps.liste_morceaux.output.hits.total.value > 0"
        foreach: "${{ steps.liste_morceaux.output.hits.hits }}"
        iteration-on-failure:
          continue: true
        steps:
          - name: morceau
            type: data.set
            with:
              m_numero: "{{ foreach.item._id | split: '.' | last | prepend: '000' | slice: -3, 3 }}"
              m_sha: "{{ foreach.item._source.sha2 }}"

          - name: lire_morceau
            type: elasticsearch.search
            with:
              index: ".fleet-fileds-fromhost-data-endpoint"
              size: 1
              query:
                ids:
                  values: ["{{ foreach.item._id }}"]

          - name: deposer_morceau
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
                dossier: "{{ variables.depot_racine }}/2_fichiers_copies"
                nom: "{{ variables.j_nom }}.zip.{{ variables.m_numero }}"
                workflow: "{{ workflow.name }}"
                execution_id: "{{ execution.id }}"
                commande: "Elastic Defend get-file : {{ variables.j_nom }}, morceau {{ variables.m_numero }}"
                requete:
                  action_id: "{{ steps.demander_journal.output.data.id }}"
                  agent_id: "{{ variables.agent_id }}"
                  autorise_par: "{{ variables.approbateur }}"
                contenu_base64: "${{ steps.lire_morceau.output.hits.hits[0]._source.data }}"

          - name: noter_morceau
            type: data.set
            with:
              j_deposes: "{% assign rep = steps.deposer_morceau.output %}{% if rep.data %}{% assign rep = rep.data %}{% endif %}{% assign fin = '.zip.' | append: variables.m_numero %}{% if rep.chemin contains fin and rep.chemin contains variables.j_nom and rep.sha256 == variables.m_sha and rep.statut == 'ok' %}{{ variables.j_deposes | plus: 1 }}{% else %}{{ variables.j_deposes }}{% endif %}"

      - name: noter_journal
        type: data.set
        with:
          preuves: "{% assign sorties = steps.etat_journal.output.data.outputs %}{% assign contenu = sorties[variables.agent_id].content.contents[0] %}{% assign total = 0 %}{% if variables.j_fini == 'oui' %}{% assign total = steps.liste_morceaux.output.hits.total.value | default: 0 %}{% endif %}{% assign poses = variables.j_deposes | plus: 0 %}{{ variables.preuves }}{{ variables.j_nom }}¦{{ total }} morceau(x)¦{{ poses }} morceau(x)¦{% if variables.j_fini == 'oui' and total > 0 and total == poses %}{{ contenu.sha256 | default: 'copié, empreinte non fournie' }}{% elsif variables.j_fini == 'refusé' %}ECHEC : refusé par Kibana ({{ variables.j_erreur }}){% elsif variables.j_fini == 'échec' %}ECHEC : le poste n'a pas pu copier le fichier{% elsif variables.j_fini == 'non' %}ECHEC : pas fini après 15 min{% elsif total == 0 %}ECHEC : copié dans Elastic, mais morceaux illisibles{% else %}ECHEC : dépôt SMB incomplet{% endif %}§"

  # Filet : chaque journal demandé a sa ligne. Une itération interrompue ne fait plus disparaître une preuve du tableau.
  - name: journaux_manquants
    type: data.set
    with:
      preuves: "{% assign p = '§' | append: variables.preuves %}{{ variables.preuves }}{% assign noms = variables.j_demandes | split: '¦' %}{% for n in noms %}{% if n != blank %}{% assign cherche = '§' | append: n | append: '¦' %}{% unless p contains cherche %}{{ n }}¦?¦0 morceau(x)¦ECHEC : copie interrompue (erreur de l'API Kibana), voir l'exécution§{% endunless %}{% endif %}{% endfor %}"

  - name: deposer_manifeste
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
        nom: "manifeste.json"
        workflow: "{{ workflow.name }}"
        execution_id: "{{ execution.id }}"
        commande: "Manifeste de la collecte malware sur {{ variables.hote_court }}"
        requete:
          action_id: "{{ variables.osquery_id }}"
        contenu:
          case_kibana: "{{ inputs.case_id }}"
          poste: "{{ variables.hote_court }}"
          agent_id: "{{ variables.agent_id }}"
          motif: "{{ inputs.motif }}"
          qualification: "{{ variables.verdict }}"
          justification: "{{ variables.justification }}"
          autorise_par: "{{ variables.approbateur }}"
          autorise_le: "{{ variables.decide_le }}"
          debut_collecte: "{{ variables.debut_collecte }}"
          fin_collecte: "{{ 'now' | date: '%Y-%m-%dT%H:%M:%SZ', 'UTC' }}"
          periode_jours: "{{ variables.jours }}"
          fichier_suspect: "{{ inputs.fichier }}"
          journaux_evtx_complets: "{{ variables.veut_bruts }}"
          reconstituer_un_journal: "cat NOM.zip.??? > NOM.zip, mot de passe elastic ; le SHA-256 ci-dessous est celui du .evtx d'origine"
          copie_du_fichier: "{{ variables.copie_etat_final }} {{ variables.copie_motif }}"
          osquery_complet: "{{ variables.osquery_fini }}"
          questions_en_echec: "{{ variables.nb_questions_echec }}"
          format_des_lignes: "question¦lignes trouvées¦lignes copiées¦SHA-256 ou état"
          preuves: "${{ variables.preuves | split: '§' }}"
          statut_des_requetes: "${{ steps.statut_osquery.output }}"
          erreurs: "${{ steps.r_erreurs.output }}"

  - name: consigner_preuve
    type: cases.addComment
    with:
      case_id: "{{ inputs.case_id }}"
      comment: |
        {% assign rep = steps.deposer_manifeste.output %}{% if rep.data %}{% assign rep = rep.data %}{% endif %}{% assign dec = steps.deposer_decision.output %}{% if dec.data %}{% assign dec = dec.data %}{% endif %}## Préservation de la collecte malware : `{{ variables.hote_court }}`
        {% if variables.preuves contains 'ECHEC' or rep.sha256 == blank or dec.sha256 == blank or rep.statut != 'ok' or dec.statut != 'ok' %}**ATTENTION : au moins un dépôt a échoué.** Les réponses restent dans Osquery > Live queries.{% else %}**Dépôts réussis : fichiers relus sur le partage SMB et identiques.**{% endif %}

        Dossier : `{% if rep.chemin != blank %}{{ rep.chemin | replace: '/manifeste.json', '' }}/{% else %}chemin non confirmé par le récepteur{% endif %}`

        | Preuve | Trouvés | Copiés | SHA-256 |
        |---|---|---|---|
        {% assign lignes = variables.preuves | split: '§' %}{% for ligne in lignes %}{% assign c = ligne | split: '¦' %}{% if c[0] != blank %}| {{ c[0] }} | {{ c[1] }} | {{ c[2] }}{% if c[1] != c[2] %} **(incomplet)**{% endif %} | {% assign fin_ligne = c[3] %}{% if fin_ligne == 'VIDE' %}aucun résultat, pas de fichier{% elsif fin_ligne contains 'ECHEC' %}**{{ fin_ligne }}**{% elsif fin_ligne == 'NON CONCLUANT' %}**non concluant** : pas de réponse exploitable{% else %}`{{ fin_ligne }}`{% endif %} |
        {% endif %}{% endfor %}| décision | - | - | {% if dec.sha256 %}`{{ dec.sha256 }}`{% else %}**ÉCHEC**{% endif %} |
        | manifeste | - | - | {% if rep.sha256 %}`{{ rep.sha256 }}`{% else %}**ÉCHEC**{% endif %} |

        _[Exécution]({{ variables.lien }})_

  - name: sortie
    type: workflow.output
    with:
      statut: "{% if variables.osquery_fini == 'oui' %}terminee{% else %}incomplete{% endif %}"
