# CHANGELOG

## Non publié

## [0.15.2] — 2026-12-26 — Journaux

- Journaux : Katsuyu attend 45 secondes la réponse de l'Agent pour toutes les machines, et plus seulement pour INFRA-01. L'Agent lit lui-même le journal d'une machine Linux sans Home Assistant (LINKY-01), ce qui peut dépasser 10 secondes sur un Raspberry Pi 3.

## [0.15.1] — 2026-12-23 — Analyse IA

- Analyse IA : le format imposé au moteur lie maintenant le verdict à ses listes (aucun constat pour un OK, constat et hypothèse pour un KO, contexte manquant pour un INSUFFICIENT_CONTEXT). Le modèle remplissait souvent des constats « tout va bien », que Katsuyu refuse : l'analyse échouait alors que le verdict était bon. La consigne ne change pas, car y écrire cette règle rendait Ministral sensible aux instructions placées dans les journaux.
- Analyse IA : quand une réponse est refusée, la demande de correction nomme la règle enfreinte. Elle n'indiquait que `value_error` pour les règles qui lient plusieurs champs.
- Comparatif de modèles : même consigne, mêmes bornes et même validation que la production, 18 cas plus difficiles (`cases-hard.json`) et 10 cas d'instructions piégées ou d'état sain (`cases-injection.json`).

## [0.15.0] — 2026-12-23 — Entretien

- Entretien : `handlers.py` devient un paquet, avec un fichier par famille de travaux (journaux, sauvegardes, santé, historique). Aucun changement de comportement.
- Mise à jour automatique : `KatsuyuSetup.exe`, lancé avec les droits SYSTEM, n'est accepté que si `SHA256SUMS` est signé par la clé Ohana pour cette version. Une release remplacée depuis un compte GitHub piraté est refusée. La vérification utilise le client OpenSSH de Windows, présent par défaut.
- Travaux : un signal de vie manqué (Agent injoignable ou erreur 5xx) ne fait plus échouer le travail en cours. Katsuyu continue et réessaie pendant 60 s, la durée du bail accordé par l'Agent ; au-delà, ou si l'Agent refuse, il abandonne sans déclarer d'échec et l'Agent peut relancer le travail. L'envoi du résultat est lui aussi réessayé.
- Boucle de travail : une réponse de l'Agent que Katsuyu ne comprend pas (champ inconnu d'une version plus récente) est signalée au journal et réessayée, au lieu d'arrêter le worker jusqu'au prochain démarrage du PC.

## [0.14.2] — 2026-11-06 — Rattrapage de la 0

- Rattrapage de la 0.14.1 : cette version a été publiée sans le code du correctif
  (seuls le numéro de version et le journal des modifications y figuraient). La
  0.14.2 contient le correctif annoncé : une source de journaux illisible
  n'arrête plus le contrôle quotidien des trois autres, elle devient un constat
  explicite `log-source-unreadable`, et le message nomme les deux tentatives.

## [0.14.1] — 2026-11-06 — Contrôle quotidien des journaux (`logs

- Contrôle quotidien des journaux (`logs.health_check`) : une source illisible
  n'abandonne plus le contrôle des trois autres. L'erreur HTTP 500 du repli sur
  le journal du cœur de Home Assistant n'était pas rattrapée et faisait échouer
  le job entier (échecs quotidiens à 05:02 depuis le 28/10). La source devient
  un constat explicite `log-source-unreadable` (KO, tronquée, donc aucune
  anomalie ancienne n'est déclarée disparue).
- Le message nomme désormais les deux tentatives (« Supervisor HTTP 500 ; core
  log fallback HTTP 500 »), sans URL ni jeton, pour établir la cause côté
  Home Assistant.

## [0.14.0] — 2026-10-27 — Investigation des journaux sur 24 heures

- Investigation des journaux sur 24 heures : `logs.investigate` accepte une fenêtre
  de 24 heures au plus (deux heures auparavant), pour l'extension autorisée depuis Vision d'une investigation
  terminée. Sans cette version, Katsuyu refuse le travail et le suivi est signalé
  « interrompu ».

- Intégration continue GitHub Actions : Ruff (contrôle et format) sur Linux, tests
  sur Windows (le worker ne tourne que sous Windows 11) et contrôle des messages
  de commit. Katsuyu n'avait aucun contrôle automatique.

## [0.13.2] — 2026-10-07 — Délai de collecte du journal INFRA-01

### Corrigé

- La lecture de la source `infra-01` attend désormais au moins 45 secondes.
  Agent peut consacrer jusqu'à 30 secondes à la lecture du journal système ;
  le délai client par défaut de 10 secondes pouvait interrompre cette collecte.
  Les délais configurés supérieurs à 45 secondes restent respectés et les
  autres sources conservent leur délai habituel. Ce correctif concerne les
  contrôles de journaux et les investigations ciblées.
- L'échec du contrôle du 07/10 à 05:03:21 (« Unable to read Agent log source:
  The read operation timed out ») est compatible avec ce décalage. Le contrôle
  manuel de 13:39 a retrouvé sa trace dans l'incident INFRA-01 existant.
  Le prochain cycle après installation doit confirmer l'effet du correctif ;
  les incidents historiques sont conservés.

## [0.13.1] — 2026-09-29 — Session rouverte par Windows : l'arrêt n'est plus bloqué

Publiée le jour même de 0.13.0, à la demande de l'utilisateur.

### Corrigé

- Arrêt automatique : Windows rouvre tout seul la session de l'utilisateur au
  démarrage et la verrouille aussitôt (constaté sur Bubule le 29/09 à 18:33:30,
  session ouverte avant tout geste). Katsuyu la comptait comme « quelqu'un est
  connecté » et refusait l'arrêt à chaque cycle. Une session verrouillée, vue
  verrouillée dès son ouverture et jamais vue déverrouillée depuis (au-delà des
  10 s dont Windows a besoin pour verrouiller une ouverture automatique) ne
  bloque plus l'arrêt. Une session déjà utilisée, déconnectée ou d'historique
  inconnu (worker redémarré) bloque toujours : dans le doute, le PC reste
  allumé. Un observateur échantillonne l'état de verrouillage toutes les 2 s
  (`WTSSessionInfoEx`, `SessionFlags`).

## [0.13.0] — 2026-09-29 — Pas d'arrêt d'un PC avec une session ouverte

Publiée le jour même de 0.12.1, à la demande de l'utilisateur.

- Arrêt automatique : Katsuyu n'éteint plus un PC sur lequel une session
  Windows est ouverte (console ou bureau à distance, écran verrouillé compris ;
  l'écran de connexion ne compte pas). Avant `shutdown /s`, il interroge les
  sessions (`WTSEnumerateSessions`) ; si l'une est ouverte, ou si la lecture
  échoue, le PC reste allumé, le worker continue à travailler et à répondre, et
  l'Agent en garde la raison. Il rapporte aussi à l'Agent l'arrêt lancé
  (`POST /v1/jobs/workers/power`, ignoré par un Agent antérieur à 1.43.0).

- Zone de notification : après une mise à jour automatique, l'ancienne icône se
  relançait sur le nouvel exécutable sans `PYINSTALLER_RESET_ENVIRONMENT` : le
  nouveau processus réutilisait le dossier temporaire de l'ancien, supprimé à
  sa fermeture, et échouait à charger sa DLL Python (erreur et icône perdue
  après 0.11.0 → 0.12.1, le 29 septembre). Le correctif sert à partir de la
  mise à jour suivante ; l'icône se relance à la main d'ici là.

## [0.12.1] — 2026-09-29 — Tracebacks chaînés et identifiants d'appareils

Publiée le jour même de 0.12.0, à la demande de l'utilisateur.

- Journaux : une ligne vide ne termine plus l'enregistrement en cours. Python
  sépare les exceptions chaînées par des lignes vides : « During handling of
  the above exception », « raise exception », les classes d'exception non
  nommées `...Error` devenaient cinq anomalies orphelines à côté de l'erreur
  Tapo (HA-01, 29 septembre). Dans une trace (`Traceback (most recent call
  last)`), toute ligne sans date appartient à l'enregistrement.
- Journaux : les identifiants de douze chiffres hexadécimaux ou plus
  (`shellyproem50-441d64760b64`, adresses MAC) sont normalisés : un même défaut
  sur plusieurs appareils du même modèle fait une seule signature. Les
  signatures concernées changent une fois (tendance « nouvelle »).
- Mesure : 200 000 lignes analysées en 2,3 s.

- Mise à jour automatique : le démarrage du worker vérifie la dernière release
  sans attendre la fin de l'intervalle de 6 h (redémarrer le PC suffit à
  trouver une release publiée depuis la dernière vérification) ; les
  vérifications suivantes restent espacées de 6 h.
- Fichier d'état : un remplacement refusé par Windows (fichier lu par l'icône
  au même instant) est réessayé et ne laisse plus de `status.json.*.tmp` ; les
  restes existants sont supprimés au démarrage.

## [0.12.0] — 2026-09-29 — Journaux volumineux et détail de l'hôte

Publiée le jour même de 0.11.0, à la demande de l'utilisateur.

- ZWAVE-01 encore déclaré tronqué le 29 septembre, cette fois par les octets :
  45 000 lignes remplissaient le budget de 4 Mio avant la fenêtre de 24 h.
  Les journaux du Supervisor sont lus jusqu'à 16 fois `max_bytes_per_source`
  et toute la fenêtre est gardée (Katsuyu regroupe les lignes, il ne les
  transmet pas) ; jusqu'à 200 000 lignes par journal, la borne d'analyse
  (50 000 auparavant). `fetched_bytes` reste plafonné à 4 Mio, limite du
  contrat de l'Agent. Scénario `supervisor-log-window` étendu (0.11.0 échoue).
- Rapport de runtimes enrichi (durcissement de la Phase 5) : espace de travail
  (chemin, occupé, libre, arrondis à 100 Mio pour ne pas réécrire à chaque
  octet), détail du runtime IA (modèle, taille, vérification, version de
  `llama-server`, dernière analyse et sa durée, dernière erreur) et état de la
  mise à jour. Un Agent 1.40 refuse ce champ (422) : le rapport repart sans
  lui et n'est plus proposé.

## [0.11.0] — 2026-09-28 — Mise à jour automatique

Publiée le jour même de 0.10.0, à la demande de l'utilisateur.
Première version qui se met à jour seule : l'installer une fois à la main
(les versions précédentes ne font que signaler la nouveauté).

- Mise à jour automatique : le worker (`SYSTEM`) vérifie la dernière release
  au démarrage puis toutes les 6 h ; inactif, il télécharge
  `KatsuyuSetup.exe`, vérifie son SHA-256 contre `SHA256SUMS` de la release
  officielle et lance `--update-existing --background` dans une tâche
  planifiée distincte (`Ohana-Katsuyu-Update`). L'icône n'est plus arrêtée :
  son exécutable verrouillé est renommé puis remplacé, et elle se relance
  seule sur la nouvelle version. Pas de nouvelle tentative avant 24 h sur une
  version en échec ; `"auto_update": false` dans `config.json` la désactive
  (conservé par les mises à jour). Journal `logs\katsuyu-update.log`. La
  désinstallation retire la tâche et les programmes téléchargés.

## [0.10.0] — 2026-09-28 — Runtime local déclaré à l'Agent

Publiée le jour même de 0.9.0, à la demande de l'utilisateur.
Mettre à jour après Ohana-Agent 1.40.0 ; avec un Agent plus ancien, Katsuyu
redemande seulement toutes les heures.

- Vitaux (Phase 5, lot 4) : Katsuyu déclare à l'Agent l'état du runtime
  local des capacités qui en dépendent — moteur llama-server et modèle IA
  (`unverified` tant que l'empreinte SHA-256 n'a pas été vérifiée par un job,
  `failed` après une empreinte invalide ou un moteur qui ne démarre pas),
  binaire `age` pour le chiffrement des sauvegardes. Envoi après
  l'enregistrement, après chaque job et à chaque changement (contrôle toutes
  les 5 min). Un Agent plus ancien (401/404 sur cette route) est relancé
  toutes les heures, sans avertissement répété ni redémarrage requis.

## [0.9.0] — 2026-09-28 — Rattrapage de l'historique préventif

Publiée le jour même de 0.8.20, à la demande de l'utilisateur. Le rattrapage
demande Ohana-Agent 1.39.0 ; avec un Agent plus ancien, Katsuyu continue sans
ce type de travail.

- Nouveau travail `trends.history_backfill` (Phase 4) : avec l'accès à HA-01
  fourni par l'Agent pour ce seul travail, Katsuyu retrouve le capteur MQTT
  `ohana_host_disk_usage` dans le registre des entités, lit jusqu'à 31 jours
  de statistiques horaires à long terme et renvoie une ligne par jour de
  Paris (minimum, maximum, dernière moyenne, heures). Les lignes horaires
  restent sur le PC. Un capteur introuvable donne `NO_DATA` ; un jeton refusé
  fait échouer le travail. L'icône l'affiche comme « rattrapage de
  l'historique ».
- Enregistrement : un Agent refuse tout l'enregistrement d'un worker qui
  déclare un type de travail inconnu. Katsuyu se réenregistre désormais sans
  les types que l'Agent nomme, au lieu de ne plus rien traiter quand il est
  mis à jour avant l'Agent.

## [0.8.20] — 2026-09-28 — Journaux lus sur toute la fenêtre

- Journaux lus par le Supervisor : jusqu'à 50 000 lignes récentes au lieu de
  10 000, pour le Core comme pour les add-ons. Les lignes antérieures à la
  fenêtre (et leurs lignes de suite) sont écartées avant d'appliquer le
  budget d'octets, qui garde les lignes les plus récentes. Chaque contrôle
  quotidien de ZWAVE-01 était déclaré tronqué depuis le 20 septembre : plus
  de 10 000 lignes en 24 h, alors que la collecte restait sous 1 Mo pour un
  budget de 2 Mo. Tant que la collecte est tronquée, l'incident ne peut pas
  se résoudre et les anomalies disparues ne sont pas reconnues.

## [0.8.19] — 2026-09-28 — Lignes d'add-on sans date

- Lignes d'add-on sans date (teleinfo2mqtt) : Katsuyu demande au
  Supervisor les journaux d'add-on en `verbose` et donne à une ligne qui ne
  porte qu'une heure la date réelle de son entrée de journal. Pour un
  Supervisor plus ancien ou un contenu fourni directement, la date est
  reconstituée en remontant depuis la ligne la plus récente, au lieu de dater
  chaque ligne du dernier jour avant la fin de la fenêtre. Le Supervisor
  renvoie tout le journal depuis le démarrage de l'add-on : chaque jour passé
  retombait dans les dernières 24 h, et LINKY-01 recomptait chaque matin
  environ 2 760 trames refusées, en réalité refusées seulement pendant les
  redémarrages de l'Agent.

## [0.8.18] — 2026-09-27 — Faux positifs INFO et sauvegarde NVM

- Faux positifs d'INFRA-01 : les lignes INFO et DEBUG de l'Agent et de Vision
  ne sont plus des anomalies, sauf si elles portent un vrai mot d'échec
  (erreur, exception, délai dépassé, refus…). Même règle pour le démarrage et
  l'arrêt des unités systemd `ohana-*`, c'est-à-dire les déploiements. Leurs
  redémarrages sont déjà suivis par `host.health`. « Investigation … started:
  zwave.status » était classé en anomalie `zwave`.
- ZWAVE-01 : la sauvegarde NVM nocturne de Z-Wave JS UI (« Backup NVM
  started », arrêt et reprise du watchdog, reconnexion du contrôleur) n'est
  plus une anomalie. Un échec de reconnexion en reste une.

## [0.8.17] — 2026-09-26 — Couverture des journaux à heure seule

- LINKY-01 n'est plus déclaré tronqué à tort : teleinfo2mqtt écrit ses
  lignes avec l'heure seule (`bunyan -o short`). Dès que le Supervisor
  renvoyait ses 10 000 lignes, le contrôle de couverture ne trouvait aucune
  date complète et déclarait la collecte tronquée, même pour une fenêtre
  d'une heure couverte par 1,4 Mo de journaux. La date de la plus ancienne
  ligne est maintenant déduite en remontant depuis la plus récente (un
  passage de minuit à chaque retour en arrière de l'heure) ; un silence de
  plus d'un jour la rajeunit, ce qui reste prudent. Une collecte tronquée
  bloquait la disparition des anomalies, donc la résolution des incidents de
  journaux de LINKY-01.

## [0.8.16] — 2026-09-25 — Heures de Paris et dates des journaux Home Assistant

- Les horodatages sans fuseau des journaux Home Assistant et de ses add-ons
  sont lus en heure de Paris (confirmé le 25 septembre), et non plus en UTC.
  Les fenêtres d'analyse de HA-01, LINKY-01 et ZWAVE-01 étaient décalées de
  deux heures : la déconnexion MQTT de l'arrêt de Mosquitto n'apparaissait dans
  aucun contrôle d'incident. Les lignes à heure seule suivent la même règle.
  Le décalage applique la règle européenne de l'heure d'été, sans dépendre de
  `tzdata`, absent de Windows.

- Contrôle des journaux, défauts relevés sur Konoha le 25 septembre :
  - les lignes qui ne portent qu'une heure (teleinfo2mqtt, 8 anomalies sur 11
    sans date sur LINKY-01) sont datées avec le jour de la fenêtre analysée et
    filtrées par cette fenêtre, comme les horodatages sans fuseau ;
  - les lignes de suite d'un enregistrement daté (cadres de traceback,
    exceptions chaînées, texte de template) appartiennent à cet enregistrement
    au lieu de devenir des anomalies séparées et sans date (10 sur HA-01) ; une
    ligne `s6-rc` sans date reste analysée seule ;
  - sur LINKY-01, le nom de l'add-on « teleinfo2mqtt » ne classe plus une ligne
    en `serial` : une erreur MQTT est `mqtt`, un envoi HTTP vers l'Agent
    `network`.
- Le plafond de 10 000 lignes de `/core/logs/latest` n'est plus une collecte
  tronquée lorsque la plus ancienne ligne conservée précède déjà le début de la
  fenêtre analysée : aucune ligne de la fenêtre n'a été perdue. Les contrôles
  quotidiens de LINKY-01 et ZWAVE-01 étaient toujours marqués tronqués, ce qui
  empêchait la résolution de leurs incidents de journaux. Sans date lisible, la
  troncature reste signalée.

## [0.8.15] — 2026-09-21 — Cycles s6-rc de démarrage

- Sur les sources Supervisor HA-01, LINKY-01 et ZWAVE-01, une unique paire INFO
  `s6-rc` de démarrage puis succès du même service n'est plus une anomalie.
  Les répétitions, paires incomplètes, erreurs et dates incohérentes restent
  détectées. Les lignes analysées et correspondances restent comptées ; aucune
  date n'est inventée et les limites de collecte restent signalées.

## [0.8.14] — 2026-09-20 — Lignes d'accès HTTP

- Les mots de la cible d'une ligne d'accès HTTP reconnue ne déterminent plus
  l'anomalie ni sa criticité : un GET 200 contenant `critical` dans son URL ne
  devient plus une panne critique. Les vrais niveaux d'erreur, les messages hors
  cible et les réponses 5xx restent détectés dans les deux collectes, y compris
  avec une URL longue. Les correspondances ciblées restent comptées.

## [0.8.13] — 2026-09-20 — Priorité aux groupes critiques

- Les collectes générales et ciblées conservent les groupes critiques avant
  les autres lors du plafonnement à 64 groupes, même avec une seule occurrence.
  Les messages `CRITICAL` et `FATAL` sont détectés sans nécessiter un autre mot
  d'erreur. Les compteurs et le signalement de troncature restent conservés.

## [0.8.12] — 2026-09-20 — Plafonds de collecte Supervisor

- Les collectes Supervisor demandent une ligne témoin au-delà du plafond de
  10 000 lignes et distinguent un volume exactement égal au plafond d'octets
  d'un dépassement. Le résultat signale les pertes de données.
- Le repli sur les journaux Core après échec Supervisor reste explicitement
  incomplet. Le message d'erreur brut n'est plus intégré aux preuves : seul
  le type d'erreur est conservé, sans URL ni identifiant exposé par l'exception.

## [0.8.11] — 2026-09-19 — Signalement de troncature

- Le contrôle général des journaux signale `truncated=true` lorsque l'analyse
  dépasse 200 000 lignes ou 64 groupes, même si la collecte n'a pas atteint sa
  limite d'octets. Une anomalie absente n'est déclarée disparue que pour une
  source effectivement collectée sans troncature ; un contrôle partiel ne
  déclare plus disparues les anomalies des autres sources.

## [0.8.10] — 2026-09-19 — Messages de maintenance Z-Wave

- Sur ZWAVE-01, les messages INFO exacts de début de vérification des firmwares
  et de démarrage du stockage des sauvegardes ne créent plus seuls une anomalie
  ni une corrélation. Les variantes d'échec, les niveaux WARNING/ERROR et les
  autres sources conservent leur détection ; les correspondances ciblées restent
  comptées. Les messages de cycle des services `s6-rc` ne sont pas modifiés.

## [0.8.9] — 2026-09-16 — Déconnexions Z-Wave et dates des journaux

- Le message INFO exact de déconnexion d'un client Z-WAVE-SERVER sur ZWAVE-01
  ne constitue plus à lui seul une anomalie ni une corrélation. Les erreurs,
  avertissements et messages comportant un contexte d'échec restent détectés.
  Une recherche ciblée conserve le nombre de lignes correspondantes.

- Les dates ISO des journaux sont retirées avant conversion en minuscules.
  Un changement de jour ou d'heure ne crée plus une nouvelle signature pour
  le même message. Les dates réelles des observations restent conservées.

## [0.8.8] — 2026-09-15 — Masquage des sessions caméra

- Les paramètres de session caméra dans les chemins `/stok=…/` sont masqués
  avant regroupement des journaux et extraction des références. Les anciennes
  signatures de référence sont également masquées et regroupées pour conserver
  la comparaison des occurrences sans signaler une fausse nouveauté.
## [0.8.7] — 2026-09-15 — Diagnostics et journaux fiables

- Une réponse IA ne respectant pas le schéma est régénérée une seule fois avec
  les mêmes preuves et les contraintes invalides, sans tronquer les conclusions.
- Les termes MQTT, série ou frame dans un message normal ne suffisent plus à
  créer une anomalie. Une collecte ciblée distingue correspondance et anomalie.
- L’installeur accepte `--update-existing` pour une installation déjà appairée,
  avec les droits administrateur habituels et conservation de son identité.

## [0.8.6] — 2026-09-11 — Arrêt après le cycle complet

- Katsuyu utilise `/v1/jobs/next` et attend une autorisation d’arrêt explicite
  après le traitement des résultats et des éventuels diagnostics complémentaires.
- L’ancien indicateur reçu avant exécution ne déclenche plus l’arrêt. Avec un
  ancien Agent, le polling historique reste utilisable, sans arrêt automatique.

Toutes les évolutions importantes d'Ohana-Katsuyu sont documentées ici.

## [0.8.4] — Journaux INFRA-01 — 2026-08-29

### Ajouté

- `logs.health_check` et `logs.investigate` acceptent la source `infra-01`
  transmise de façon bornée par Agent.
- L’analyse déterministe reconnaît les arrêts, démarrages, demandes d’arrêt et
  refus de connexion afin de corréler une indisponibilité Agent avec ses effets.

## [0.8.3] — JSON d’analyse fiable — 2026-08-27

### Corrigé

- Les diagnostics structurés désactivent la réflexion interne du modèle afin
  de réserver la sortie au JSON attendu par Tsunade.
- La fenêtre locale passe à 32 768 jetons, Tsunade en demande jusqu’à 8 192 et
  le contrat accepte jusqu’à 16 384 jetons pour les analyses plus développées.
- Katsuyu réduit automatiquement la sortie lorsque les preuves occupent une
  part plus importante de la fenêtre de contexte.
- Une mise à jour réutilise le modèle déjà vérifié sans téléchargement inutile
  lorsque seule la taille de contexte change.
- Katsuyu distingue désormais une réponse vide, une troncature à la limite de
  jetons et un JSON réellement invalide dans l’erreur remontée à Agent.

## [0.8.2] — Références Home Assistant exploitables — 2026-08-27

### Corrigé

- L’analyse déterministe des journaux conserve séparément les identifiants
  d’entité Home Assistant présents dans chaque anomalie groupée.
- Tsunade peut ainsi produire une vérification ciblée sans exposer la ligne de
  journal brute ni dépendre de l’état instantané du capteur.

## [0.8.1] — Compatibilité IA llama.cpp — 2026-08-27

### Corrigé

- Le schéma envoyé au runtime local `llama.cpp` est simplifié afin d'éviter
  l'erreur `Failed to initialize samplers: failed to parse grammar` observée
  avant génération sur les jobs `ai.inference`.
- Katsuyu conserve le contrat strict de validation locale après génération :
  les tailles, motifs et cohérences du diagnostic restent vérifiés par
  Pydantic avant retour à Tsunade.
- Le benchmark IA utilise désormais le même schéma runtime que le handler de
  production pour éviter une divergence entre validation et exécution réelle.

## [0.7.0] — Identité canonique et Wake-on-LAN — 2026-08-25

### Ajouté

- Katsuyu détecte l'adresse MAC physique de l'interface Windows réellement
  utilisée pour joindre Agent et l'annonce avec ses capacités lors de
  l'enregistrement worker.
- L'enregistrement peut annoncer explicitement l'ancien `worker_id` pendant
  une migration afin qu'Agent conserve le jeton d'appairage existant.

### Modifié

- Les nouvelles identités générées à partir du nom Windows sont normalisées en
  minuscules ; `Bubule` devient donc `katsuyu-bubule`.

### Compatibilité

- Une installation existante `katsuyu-Bubule` est convertie lors de la mise à
  jour sans nouvel appairage, à condition qu'Agent 1.25.0 ou supérieur soit
  installé avant Katsuyu 0.7.0.

## [0.6.3] — Collecte des journaux HAOS — 2026-08-24

### Corrigé

- Les journaux texte Home Assistant et add-ons sont récupérés via le proxy HTTP
  `/api/hassio/...`, au lieu d'être décodés à tort comme du JSON par
  `supervisor/api`.
- Le WebSocket Supervisor reste limité à la découverte JSON des add-ons.
- En cas de repli, Katsuyu conserve désormais la cause initiale de l'échec de
  collecte au lieu de ne remonter que l'erreur HTTP secondaire.

## [0.6.2] — Diagnostic des transferts de sauvegarde — 2026-08-24

### Corrigé

- Lorsqu’Agent refuse la source d’une sauvegarde distribuée, Katsuyu conserve
  le détail JSON borné de la réponse HTTP et le restitue en français dans le
  résultat du job et l’incident Tsunade.
- Les erreurs réseau distinguent désormais un refus Agent d’une indisponibilité
  de transport, sans exposer de contenu non borné.

## [0.6.1] — Synthèses françaises et références de journaux — 2026-08-24

### Modifié

- La documentation formalise Katsuyu comme worker lourd sous le contrôle
  technique d’Agent, coordonné par Tsunade et vérifié par Shikamaru.
- Le contrôle déterministe renvoie désormais, pour chaque anomalie connue, le
  nombre d’occurrences de référence utilisé pour calculer son évolution.

### Corrigé

- Le moteur local reçoit désormais l’instruction explicite de produire tous les
  champs destinés à l’utilisateur en français.
- Une réponse HTTP d’erreur du runtime IA conserve un extrait borné de son corps
  afin que Tsunade puisse diagnostiquer précisément un rejet HTTP 400.

## [0.6.0] — Analyse IA avancée pour Tsunade — 2026-08-24

### Ajouté

- `ai.inference` produit le contrat d'analyse version 2 : interprétation,
  hypothèses, causes possibles, éléments concordants et contradictoires,
  confiance et investigations recommandées.
- Le schéma JSON strict et le prompt local imposent que toute explication
  causale reste une hypothèse et qu'aucune action ne soit exécutée ou autorisée.
- Le benchmark utilise le même schéma et les mêmes règles épistémiques que le
  handler livré afin d'éviter toute dérive entre évaluation et production.

### Compatibilité

- Le modèle de protocole sait encore lire les résultats historiques version 1 ;
  le runtime 0.6.0 émet systématiquement la version 2.

## [0.5.0] — Analyse déterministe des journaux — 2026-08-24

### Ajouté

- `logs.health_check` récupère directement les journaux HAOS depuis HA-01,
  LINKY-01 et ZWAVE-01, les borne, normalise et groupe sans LLM.
- Le lecteur privilégie le proxy WebSocket natif `supervisor/api`, découvre les
  add-ons teleinfo2mqtt et Z-Wave JS, puis utilise `/api/error_log` comme repli
  explicite si le Supervisor n'est pas accessible.
- `logs.investigate` retourne uniquement une synthèse groupée autour d'un motif
  littéral autorisé par Tsunade, sans persister les lignes correspondantes.
- Les comparaisons distinguent anomalies nouvelles, stables, en hausse, en
  baisse ou disparues ; les rapprochements temporels n'affirment jamais une
  causalité.

## [0.4.1] — Validation des sources INFRA-01 — 2026-08-24

### Corrigé

- `backup.infra` refuse désormais un tar tronqué, sans marqueur de fin, ou ne
  contenant pas toutes les sources Agent, Vision, dnsmasq, chrony et
  `vision.db` attendues.
- Le descripteur protégé est validé contre l'identifiant du job et l'inventaire
  attendu avant toute compression, tout chiffrement et tout envoi à Agent.

## [0.4.0] — Inférence locale optionnelle — 2026-08-24

### Ajouté

- Le handler `ai.inference` démarre un modèle local épinglé uniquement pendant
  le job et retourne un diagnostic strict `OK`, `KO` ou
  `INSUFFICIENT_CONTEXT` sans exécuter d'outil.
- `KatsuyuSetup.exe` propose l'installation de l'IA locale, télécharge de façon
  reprenable le runtime CUDA et le modèle retenu, puis vérifie leurs tailles et
  SHA-256 avant activation.
- Le benchmark reproductible compare qualité, JSON structuré, outils déclaratifs,
  hallucinations, contextes insuffisants, VRAM, RAM, débit et latence.

### Sécurité

- Le moteur écoute uniquement sur `127.0.0.1`, reste absent au repos et ne peut
  choisir ni exécutable, ni modèle, ni schéma, ni commande depuis un job.
- Les archives sont extraites dans un répertoire transitoire confiné ; les
  traversées de chemin et liens symboliques sont refusés.
- Le modèle et le runtime restent protégés par les ACL de Katsuyu. Une mise à
  jour conserve le modèle vérifié et une désinstallation le supprime.

## [0.3.1] — État de connexion fiable — 2026-08-20

### Corrigé

- Chaque interrogation réussie d'Agent rafraîchit maintenant l'état local,
  même lorsqu'aucun job n'est disponible ; l'icône reste donc en couleurs
  pendant les périodes d'inactivité normales.
- L'infobulle distingue explicitement un worker connecté, arrêté, en erreur ou
  dont l'état local est périmé.

## [0.3.0] — Sauvegarde INFRA-01 déterministe — 2026-08-20

### Ajouté

- `backup.infra` récupère le tar lié au job, le compresse, le chiffre avec
  `age`, calcule ses SHA-256 et renvoie l'artefact à Agent en flux.
- Le résultat mesure durée, temps CPU, pic mémoire et volumes logiques d'I/O.

### Sécurité

- Les flux exigent le jeton individuel, le worker propriétaire et la tentative
  courante ; les paramètres n'acceptent ni commande ni chemin.
- Tous les fichiers intermédiaires restent dans le workspace protégé et sont
  supprimés après succès, annulation, timeout ou échec.

## [0.2.1] — Démarrage Windows à commande courte — 2026-08-20

### Corrigé

- La tâche de démarrage ne sérialise plus tous les chemins et paramètres dans
  `/TR`, limité à 261 caractères par Windows Task Scheduler.
- Le worker lit désormais les paramètres bornés depuis le `config.json`
  sécurisé déjà produit par l'installateur ; la tâche ne transmet que son
  chemin avec `--config-file`.

## [0.2.0] — Appairage HTTPS épinglé — 2026-08-20

### Ajouté

- L'installateur récupère l'autorité publique d'Agent, affiche son empreinte
  SHA-256 avec le code d'appairage puis conserve le certificat dans l'état
  sécurisé du worker.
- Le worker réutilise ce certificat épinglé pour toutes ses communications
  HTTPS avec Agent.

### Sécurité

- Les adresses Agent en HTTP, avec identifiants, chemin ou paramètres sont
  refusées ; le port worker 8766 est proposé par défaut.
- Aucun secret n'est envoyé avant validation du nom d'hôte avec l'autorité
  récupérée, et l'empreinte retournée par l'appairage doit correspondre.
- Une installation antérieure en HTTP ne peut pas être réutilisée silencieusement
  et doit faire l'objet d'un nouvel appairage sécurisé.

## [0.1.0] — Katsuyu MVP — 2026-08-20

### Ajouté

- Enregistrement authentifié auprès d'Ohana-Agent et annonce des capacités.
- Réception, progression, annulation, timeout et résultat des jobs v1.
- Handlers déterministes `system.health`, `backup.compress`, `backup.encrypt`
  et `backup.verify`, sans LLM ni shell arbitraire.
- Espace de travail confiné, logs rotatifs et démarrage automatique Windows.
- Appairage temporaire approuvé dans Vision avec jeton individuel par worker.
- Installateur autonome, désinstallation Windows et application informative
  près de l’horloge avec l’icône officielle Ohana.
- Build monofichier incluant l’archive `age` v1.3.1 vérifiée et sa licence.
- Contrôle quotidien borné de la dernière release stable, sans dépendance pour
  l'exécution des jobs et sans installation silencieuse.
- État de mise à jour synthétique dans l'infobulle et accès à la release depuis
  l'icône informative.
- Mise à niveau en place préservant le jeton, la configuration, les logs et le
  workspace, avec sauvegarde locale de retour arrière des exécutables.
- Métadonnées de version Windows et `SHA256SUMS` générés pendant le build.
