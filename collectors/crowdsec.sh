#!/bin/sh
# plume-source: crowdsec
# plume-emits: fields=acq_agent_pods,acq_agent_pods_failed,acq_agent_pods_read,acq_counters_reset,acq_frozen_sources,acq_parsed,acq_parsed_delta,acq_pour,acq_pour_delta,acq_reads,acq_reads_delta,acq_sources,acq_unparsed,acq_unparsed_delta,acq_unparsed_sources,acq_verdict,acq_whitelisted,acq_whitelisted_delta,acquisition,action,agent_ready,lapi_ok,last_alert_age_s,scenarios_broken,scenarios_loaded
# Capteur Plume : INGÈRE les alertes CrowdSec (cscli) -> events source=crowdsec.
# On NE refait PAS la détection/le ban : CrowdSec reste l'IPS, le SOC corrèle/notifie/investigue.
# Requiert cscli + jq. ROOT. Optionnel (skip si absents). Dédup par id d'alerte (idempotent).
#
# DEAD-MAN'S-SWITCH : à CHAQUE run (timer 5 min) on ship AUSSI un battement de SANTÉ
# (source=crowdsec category=health) MÊME quand 0 alerte -> Plume distingue « 0 attaque (normal) » de
# « moteur CrowdSec mort/cassé ». Le SILENCE de ce battement (>~25 min) lève une alerte MUET (collecteur
# CONTINU crowdsec-health, cf. main.rs) ; scenarios_broken>0 lève une alerte de détection (T1562.001).
set -eu
. "${PLUME_LIB:-$(dirname "$0")/lib.sh}"
# P10.32-g — CHAQUE EXÉCUTION EST BORNÉE DANS LE TEMPS. Une exécution qui ne rendait pas (`kubectl exec` dans un pod
# dont le nœud ne répond plus, `docker exec` sur un démon figé, une LAPI qui ne répond pas) tenait le passage entier :
# le battement ne partait pas, et son silence était lu comme un capteur mort. Toute exécution externe du capteur
# (`cscli`, `kubectl`/`k3s kubectl`, la commande `PLUME_CSCLI`) passe par `_borne`, qui la coupe au bout de
# `CS_DELAI_EXEC` secondes, avec l'outil `timeout` des capteurs voisins (`mail.sh`, `yara.sh`) : pas de dépendance
# neuve. Le délai est un ordre de grandeur de conception (un `cscli metrics` rend en quelques secondes), pas une
# valeur relevée. L'outil est ÉPROUVÉ avant d'être cru (une exécution bornée de `sh -c :`) : absent ou
# inutilisable (une forme ancienne de `timeout` qui ne prend pas la durée en premier argument), les exécutions
# partent sans délai et le battement le DIT ; aucun délai n'est annoncé qui ne serait pas posé.
# Une exécution coupée rend le code 124 : c'est un échec de CE pod (compté dans `acq_agent_pods_failed`, distinct
# d'une sortie illisible : le message dit combien ont été coupés), ou hors cluster un aveu nommé (`alertes/LAPI`,
# `hub/agent`, `journal/agent`, `acquisition`, `listes-blanches`) qui dit le délai. Une coupure de la résolution
# (`resolution/lapi`, `resolution/agent`), du `get` de la ressource (`pods/ressource`) ou de la liste des pods
# (`pods/liste`) est dite au battement, et dans l'aveu quand il part. AUCUN REPLI N'EST RETENTÉ APRÈS UNE COUPURE, il
# attendrait la même API ou le même processus : ni `metrics -o json` après `metrics show`, ni le second outil kube
# (`kubectl` après `k3s kubectl`) pour résoudre la LAPI — le passage continue alors sans voie vers la `cscli` de la
# LAPI : ses lectures sont en échec et avouées, le battement part —, ni le Deployment après le DaemonSet de
# l'agent, ni la LAPI à la place d'un agent dont la résolution est coupée (ses lectures sont en échec, pas lues
# ailleurs). Seule la lecture par la ressource, après un `get` ou une liste coupés, reste tentée : c'est la seule
# lecture restante de l'acquisition, bornée elle aussi. LE COÛT D'UN PASSAGE EST BORNÉ : au plus 26 exécutions bornées en
# mode kube (sonde de l'outil, résolution de la LAPI et de l'agent, alertes, hub, journal, ressource, liste des pods,
# puis `CS_PODS_BORNE` pods), soit au pire 26 × 10 s, sous la période de 5 min du minuteur livré. Une résolution de la
# LAPI coupée n'y ajoute rien : elle s'arrête au premier outil, et les alertes ne s'exécutent plus.
CS_DELAI_EXEC=10
CS_BORNE_OUTIL=0
if command -v timeout >/dev/null 2>&1 && timeout "$CS_DELAI_EXEC" sh -c : >/dev/null 2>&1; then CS_BORNE_OUTIL=1; fi
_borne() { if [ "$CS_BORNE_OUTIL" -eq 1 ]; then timeout "$CS_DELAI_EXEC" "$@"; else "$@"; fi; }
cs_coupe() { if [ "$1" -eq 124 ] && [ "$CS_BORNE_OUTIL" -eq 1 ]; then return 0; fi; return 1; }
_cs_delai=""   # exécutions coupées par le délai ce passage, dites au battement et dans l'aveu
NS="${PLUME_CROWDSEC_NS:-crowdsec}"; LAPI="${PLUME_CROWDSEC_LAPI:-crowdsec-lapi}"
AGENT="${PLUME_CROWDSEC_AGENT:-crowdsec-agent}"   # le HUB (scénarios) vit sur l'AGENT, pas la LAPI
# Commande cscli selon le MODE de déploiement : PLUME_CSCLI explicite > cscli sur l'hôte > k3s (exec dans
# le pod LAPI : en k3s CrowdSec tourne en pod, pas de cscli sur l'hôte) > skip. # shellcheck disable=SC2086
# `CS_ACCES` nomme le chemin pris, pour qu'une lecture en échec soit avouée SOUS SON NOM (en Docker, la commande
# configurée, par exemple `docker exec <conteneur> cscli` : seul son premier mot est dit, le nom du conteneur reste à
# l'installation). `CS_LAPI_KUBE` : l'outil kube par lequel `cscli` atteint la LAPI, vide hors de ce repli.
CS_LAPI_KUBE=''
CS_LAPI_COUPEE=0   # 1 = la résolution de la LAPI par l'outil kube est coupée par le délai : aucune voie vers sa `cscli`
if [ -n "${PLUME_CSCLI:-}" ]; then cscli_cmd() { _borne $PLUME_CSCLI "$@"; }
  _w=${PLUME_CSCLI#"${PLUME_CSCLI%%[! ]*}"}; _w=${_w%% *}; _w=${_w##*/}
  case "$_w" in ''|*[!A-Za-z0-9._-]*) _w='?' ;; esac
  CS_ACCES="commande PLUME_CSCLI ($_w)"
elif command -v cscli >/dev/null 2>&1; then cscli_cmd() { _borne cscli "$@"; }; CS_ACCES="cscli local"
else
  # `k3s kubectl` puis `kubectl` ; une résolution coupée par le délai n'essaie pas le second outil.
  _cs_lapi_coupe=''
  for _t in "k3s kubectl" kubectl; do
    command -v "${_t%% *}" >/dev/null 2>&1 || continue
    # shellcheck disable=SC2086
    _rc=0; _borne $_t -n "$NS" get deploy "$LAPI" >/dev/null 2>&1 || _rc=$?
    if [ "$_rc" -eq 0 ]; then CS_LAPI_KUBE=$_t; break; fi
    if cs_coupe "$_rc"; then _cs_lapi_coupe=$_t; break; fi
  done
  if [ -n "$CS_LAPI_KUBE" ]; then
    # shellcheck disable=SC2086
    cscli_cmd() { _borne $CS_LAPI_KUBE -n "$NS" exec "deploy/$LAPI" -- cscli "$@"; }; CS_ACCES="exec kube dans deploy/$LAPI"
  elif [ -n "$_cs_lapi_coupe" ]; then
    # Une résolution COUPÉE n'est pas une absence : le déploiement existe peut-être, derrière une API qui ne répond pas.
    # Le passage continue SANS voie vers `cscli` côté LAPI, sur le modèle d'une résolution de l'agent coupée : chaque
    # lecture qui en dépend (les alertes ; l'agent quand la LAPI le porte) est en échec, sans exécution, et avouée
    # comme telle ; la coupure est dite (`resolution/lapi`) ; l'agent reste lu s'il se résout. Sortir ici taisait le
    # battement, et son silence se lisait comme un capteur mort.
    cscli_cmd() { return 1; }; CS_ACCES="aucune voie (resolution de deploy/$LAPI par $_cs_lapi_coupe coupee par le delai)"
    _cs_delai="$_cs_delai resolution/lapi"; CS_LAPI_COUPEE=1
  else plume_unavailable crowdsec missing-dependency "aucun acces a cscli (ni binaire local, ni deploiement LAPI joignable)"; fi
fi
# Résolution de l'AGENT (hub/scénarios + LOG) pour le battement de SANTÉ. L'agent CrowdSec est un DaemonSet
# (ds/) — PAS un Deployment — donc on sonde ds/ puis deploy/ (jamais un nom de pod figé). host/explicite
# (cscli local) voient le hub local ; sinon on exec/log dans la ressource agent kube. # shellcheck disable=SC2086
KUBE=""
if command -v k3s >/dev/null 2>&1; then KUBE="k3s kubectl"
elif command -v kubectl >/dev/null 2>&1; then KUBE="kubectl"; fi
AGENT_REF=""
CS_AGENT_PAR_KUBE=0   # 1 = l'agent est lu par `exec` dans la ressource kube (ses pods), pas par un cscli local
CS_LAPI_PAR_KUBE=0    # 1 = repli : pas d'agent distinct, l'acquisition est lue par `exec` dans les pods de la LAPI
_cs_ko=""    # lectures PRESENTES mais en echec ce passage, avouees en une fois a la fin
# S36 — « JE N'AI PAS TROUVE L'AGENT » ET « JE N'AI PAS PU LE CHERCHER » RENDAIENT LE MEME MOT.
# Quand aucun outil kube n'est la, `KUBE` est vide et il n'y a rien a chercher : c'est le mode hote,
# nominal, et on se tait. Mais quand un outil kube EST la et que ni le DaemonSet ni le Deployment ne
# repondent, le chemin du LOG de l'agent est perdu — or ce log est le SEUL signal fiable d'un
# scenario qui echoue a charger (l'en-tete de ce fichier le dit et le mesure). Le capteur publiait
# alors `scenarios_broken: -1` a la severite 0 : un inconnu presente comme du calme. L'inconnu reste
# publie tel quel — une regle livree en depend — mais il est desormais ACCOMPAGNE d'un aveu.
# LE COUT EST NOMME : un hote portant `kubectl` ET un CrowdSec natif avouera ce trou a chaque
# passage. Ce n'est pas une fausse alerte — sur cet hote, les erreurs de chargement de scenarios ne
# sont effectivement PAS mesurees — et la dedup horaire du canal en borne le volume.
# Une résolution COUPÉE par le délai n'essaie pas le Deployment après le DaemonSet, et l'agent n'est pas lu dans la
# LAPI à sa place (repli plus bas) : un agent qui existe peut-être, derrière une API qui ne répond pas, n'est pas
# « absent ». Ses lectures sont en échec, et la coupure est dite (`resolution/agent`).
CS_AGENT_COUPE=0
if [ -n "$KUBE" ]; then
  for _t in ds deploy; do
    # shellcheck disable=SC2086
    _rc=0; _borne $KUBE -n "$NS" get "$_t" "$AGENT" >/dev/null 2>&1 || _rc=$?
    if [ "$_rc" -eq 0 ]; then AGENT_REF="$_t/$AGENT"; break; fi
    if cs_coupe "$_rc"; then CS_AGENT_COUPE=1; _cs_delai="$_cs_delai resolution/agent"; break; fi
  done
  [ -n "$AGENT_REF" ] || _cs_ko="$_cs_ko journal/agent"
fi
ALOG_C="${PLUME_CROWDSEC_AGENT_CONTAINER:-crowdsec-agent}"   # conteneur agent (exec/logs ciblés)
if [ -n "${PLUME_CSCLI:-}" ]; then cscli_agent() { _borne $PLUME_CSCLI "$@"; }; CS_ACCES_AGENT=$CS_ACCES
elif command -v cscli >/dev/null 2>&1; then cscli_agent() { _borne cscli "$@"; }; CS_ACCES_AGENT=$CS_ACCES
elif [ -n "$AGENT_REF" ]; then cscli_agent() { _borne $KUBE -n "$NS" exec "$AGENT_REF" -c "$ALOG_C" -- cscli "$@"; }; CS_AGENT_PAR_KUBE=1; CS_ACCES_AGENT="exec kube dans $AGENT_REF"
elif [ "$CS_AGENT_COUPE" -eq 1 ]; then cscli_agent() { return 1; }; CS_ACCES_AGENT="aucune voie (resolution de ds/deploy $AGENT coupee par le delai)"
else cscli_agent() { cscli_cmd "$@"; }; CS_ACCES_AGENT=$CS_ACCES   # repli : pas d'agent kube distinct -> la LAPI porte le hub
  [ -z "$CS_LAPI_KUBE" ] || CS_LAPI_PAR_KUBE=1
fi
# Logs de l'AGENT pour DÉTECTER le deadlock moteur. DÉCISIF (validé crowdsec v1.7.8) : un scénario qui ÉCHOUE
# à charger ses data-files reste status:"enabled" / tainted:null dans `hub list` -> le hub NE voit PAS la
# panne. Seul signal fiable = le LOG agent ('not found in expr library' / 'unable to init data for file').
# Lisible seulement en k3s/kubectl (ds|deploy/$AGENT) ; sinon false -> scenarios_broken=-1 (inconnu, la règle
# la regle de sante ne fire pas sur transitoire). NB FENÊTRE --since=15m : capte les erreurs de (re)chargement récentes
# (startup/SIGHUP/évaluation) ; backstop pour une cécité durable = l'alerte MUET du capteur CONTINU
# crowdsec-health (silence du battement) si l'agent meurt vraiment.
if [ -n "$AGENT_REF" ]; then agent_logs() { _borne $KUBE -n "$NS" logs "$AGENT_REF" -c "$ALOG_C" --since=15m; }
else agent_logs() { false; }   # host/explicite : pas de chemin log pod -> scenarios_broken=-1 (inconnu)
fi
command -v jq >/dev/null 2>&1 || plume_unavailable crowdsec missing-dependency "jq absent"
plume_init
# P10.32-k — SEUIL DE « LIT, MAIS SURTOUT EN LISTE BLANCHE », en pour cent des lignes analysées. Au-delà de
# neuf lignes sur dix écartées, la détection ne porte plus que sur un résidu : c'est un ordre de grandeur de
# conception, pas une valeur relevée sur une installation. Une installation dont le trafic légitime vient
# massivement d'adresses privées (réseau interne servi sans mandataire) le relève ; à 100, il ne part plus que
# lorsque toutes les lignes analysées sont en liste blanche et qu'une au moins a pourtant été versée.
CS_WL_SEUIL="${PLUME_CROWDSEC_WHITELIST_SHARE_MAX:-90}"
case "$CS_WL_SEUIL" in
  [1-9]|[1-9][0-9]|100) ;;
  *) plume_reglage_illisible crowdsec PLUME_CROWDSEC_WHITELIST_SHARE_MAX "$CS_WL_SEUIL" 90 "l'environnement du capteur"; CS_WL_SEUIL=90 ;;
esac
# P10.32-k (prolongation, mesuré en production) — DURÉE SANS AUCUNE LIGNE AUX SCÉNARIOS, en
# heures, avant que `tout_en_liste_blanche` refuse de conclure. Un site dont un CDN arrête les robots en amont
# ne voit, la plupart des heures, aucune ligne à adresse publique : refuser à chaque passage (sévérité 3, aveu
# horaire) criait un fait de quelques heures comme une panne. Sous ce seuil le verdict se nomme
# `en_liste_blanche_sous_le_seuil` (sévérité 1, durée et seuil dits, aucun aveu) ; au seuil, le refus d'avant.
# 0 = refus immédiat (le comportement d'avant). Défaut 24 : une journée entière sans une seule ligne aux
# scénarios n'est plus un creux de trafic, c'est un ordre de grandeur de conception, pas une valeur relevée.
CS_SANS_SCEN_H="${PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES:-24}"
case "$CS_SANS_SCEN_H" in
  0|[1-9]|[1-9][0-9]|[1-9][0-9][0-9]|[1-9][0-9][0-9][0-9]) ;;
  *) plume_reglage_illisible crowdsec PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES "$CS_SANS_SCEN_H" 24 "l'environnement du capteur"; CS_SANS_SCEN_H=24 ;;
esac

# ── 1) ALERTES (chemin existant) : ne SORT PLUS si vide -> le battement de santé ci-dessous part TOUJOURS.
# S36 — `|| echo ''` REMPLACAIT LE STATUT DE LA LECTURE PAR CELUI D'UN `echo`, c'est-a-dire par un
# succes. `lapi_ok` etait ensuite deduit du fait que la sortie soit NON VIDE : une LAPI joignable
# n'ayant aucune alerte rend `[]` — non vide — donc le drapeau restait juste par accident de format.
# Il est desormais tire du CODE DE RETOUR, qui est ce qu'on voulait dire, et l'echec est AVOUE :
# `agent_ready` seul decidait de la severite du battement, si bien qu'un agent interrogeable et une
# LAPI muette produisaient le message « CrowdSec santé », rassurant, sur une lecture qui avait rate.
_rc=0; raw=$(cscli_cmd alerts list --limit 0 -o json 2>/dev/null) || _rc=$?
if [ "$_rc" -eq 0 ]; then
  lapi_ok=1
else
  lapi_ok=0; raw=''; _cs_ko="$_cs_ko alertes/LAPI"
  if cs_coupe "$_rc"; then _cs_delai="$_cs_delai alertes/LAPI"; fi
fi
[ -z "$raw" ] && raw='[]'
events=""
n=0
tmpf=$(mktemp)
# S36 — L'ECHEC DU DECODAGE ETAIT LA MEME CHOSE QUE « AUCUNE ALERTE ». La branche `else` de ce test
# ne faisait RIEN : un `jq` absent, casse, ou une reponse LAPI dont la forme a change produisaient
# zero event, exactement comme une periode sans la moindre alerte. Le `else` DIT maintenant ce qu'il
# constate ; l'aveu part plus bas, avec les autres, en une fois.
if ! printf '%s' "$raw" | jq -r '.[] | [ (.id|tostring), (.source.value // "-"), (.scenario // "-") ] | @tsv' > "$tmpf" 2>/dev/null; then
  _cs_ko="$_cs_ko alertes/forme"
else
  TAB=$(printf '\t')
  while IFS="$TAB" read -r id ip scen; do
    [ -z "$id" ] && continue
    n=$((n + 1)); [ "$n" -gt 200 ] && break
    m=$(json_escape "$(printf 'CrowdSec: %s (src %s)' "$scen" "$ip")")
    # P10.32-i — `.source.value` et `.id` viennent de la LAPI, et le filtre `*.*|*:*` ne garde qu'un
    # point ou deux-points : il ne prouve l'absence ni de guillemet ni d'antislash. Une valeur
    # `x","severity":0,"category":"info","z":"` reecrivait severite et categorie (cle dupliquee, la
    # derniere gagne). Les deux sont donc echappees la ou elles entrent dans le JSON.
    ipf=""
    case "$ip" in *.*|*:*) ipf=",\"src_ip\":\"$(json_escape "$ip")\"" ;; esac
    idj=$(json_escape "$id")
    events="$events${events:+,}{\"ts\":$ts,\"source\":\"crowdsec\",\"category\":\"network\",\"severity\":3,\"message\":\"$m\",\"dedup\":\"crowdsec-$idj\"$ipf,\"fields\":{\"action\":\"blocked\"}}"
  done < "$tmpf"
fi
rm -f "$tmpf"

# ── 2) SANTÉ (dead-man's-switch) : interroge l'AGENT (hub + LOG) + la LAPI, ship UN battement à CHAQUE run
# (même 0 alerte). scenarios_loaded = `cscli hub list -o json | .scenarios | length` (INFORMATIF, ~59 sain ;
# PAS un signal de panne : le hub reste « enabled » même scénario cassé). scenarios_broken = ERREURS DE
# CHARGEMENT lues dans le LOG agent (seul signal fiable, cf. ci-dessus). agent_ready = hub interrogeable ;
# lapi_ok = `alerts list` a répondu ci-dessus ; last_alert_age_s informatif.
agent_ready=0; scen_loaded=-1; scen_broken=-1
# S36 — meme correction, meme raison : le statut du `hub list` etait remplace par celui d'un `echo`.
# Une sortie vide se lisait « agent non interrogeable », ce qui est le bon verdict, mais il n'etait
# accompagne d'AUCUN aveu : le battement disait « INJOIGNABLE » a la severite 3 et rien ne remontait
# par le canal de couverture, la ou une regle livree alerte deja.
_rc=0; hub=$(cscli_agent hub list -o json 2>/dev/null) || _rc=$?
if [ "$_rc" -ne 0 ]; then
  hub=''; _cs_ko="$_cs_ko hub/agent"
  if cs_coupe "$_rc"; then _cs_delai="$_cs_delai hub/agent"; fi
fi
if [ -n "$hub" ]; then
  agent_ready=1
  scen_loaded=$(printf '%s' "$hub" | jq -r '(.scenarios // []) | length' 2>/dev/null || echo -1)
fi
# scenarios_broken = nb de lignes d'erreur de chargement dans le log agent (15 min). -1 si log inaccessible
# (modes host/explicite, RBAC, réseau) -> inconnu -> la règle de santé (CAST(-1)>0 faux) ne fire pas sur transitoire.
# Un journal coupé par le délai n'est pas un journal inaccessible : -1 reste publié, et la coupure est avouée.
_rc=0; logs=$(agent_logs 2>/dev/null) || _rc=$?
if [ "$_rc" -eq 0 ]; then
  scen_broken=$(printf '%s\n' "$logs" | grep -cE 'not found in expr library|unable to init data' || true)
  [ -z "$scen_broken" ] && scen_broken=0
elif cs_coupe "$_rc"; then
  _cs_ko="$_cs_ko journal/agent"; _cs_delai="$_cs_delai journal/agent"
fi
# ── 2 bis) CE QUE CROWDSEC LIT (P10.32-g). Le battement disait que le moteur TOURNE, jamais qu'il LIT.
# Une acquisition tombée à zéro ligne — fichier de journal renommé à la recréation d'un pod, chemin
# faux, montage perdu — laissait la source « fraîche » avec 0 alerte : indiscernable du calme.
# `cscli metrics show acquisition -o json` porte, par source d'acquisition, les compteurs `reads`,
# `parsed`, `unparsed`, `pour`, `whitelisted` (repli `cscli metrics -o json`, forme des versions qui
# n'ont pas `metrics show`).
#
# QUI LES PORTE, PAR MODE. Les métriques d'acquisition vivent dans le processus qui LIT les journaux :
# l'AGENT. En k3s c'est le DaemonSet agent, pas la LAPI — d'où `cscli_agent`, déjà résolu plus haut
# dans le même ordre (PLUME_CSCLI > cscli local > exec dans l'agent kube). En hôte natif (systemd) et
# en Docker, agent et LAPI sont le MÊME processus : `cscli` local, ou `PLUME_CSCLI` (par exemple
# `docker exec <conteneur> cscli` — le nom du conteneur est celui de l'installation, pas du dépôt).
# CHAQUE POD EST LU. `exec ds/<agent>` vise UN pod du DaemonSet, choisi par kubectl : sur un parc multi-nœuds,
# les compteurs des autres agents n'étaient pas lus. Quand l'acquisition est lue par `exec` dans une ressource kube
# (le DaemonSet ou le Deployment de l'agent ; à défaut d'agent distinct, le Deployment de la LAPI — le REPLI), le
# capteur lit le sélecteur `matchLabels` de la ressource, liste ses pods (`get pods -l`, droit `list` sur les pods
# du namespace), écarte ceux qui sont terminés (`Succeeded`, `Failed`), et exécute dans CHACUN, par ordre de nom,
# UNE commande par passage, `cscli metrics -o json`, qui porte l'acquisition ET la répartition par liste blanche.
# Au plus `CS_PODS_BORNE` pods sont lus par passage ; le reste est compté non lu. Les compteurs sont agrégés PAR
# SOURCE (une source qui lit dans un pod et rien dans un autre lit ; muette dans tous les pods lus, elle est figée,
# comme avant) ; l'état local est tenu PAR POD (clé `<pod> <source>`), si bien qu'un pod en échec ce passage ne
# fait ni échouer les autres ni compter, au passage où il revient, ses lignes d'avant comme celles de l'intervalle :
# ses entrées d'état sont gardées telles quelles — comme celles d'un pod listé au-delà de la borne (2 bis, plus bas :
# forme de l'état et ensemble des pods). Un pod unique garde la clé d'avant (la source seule) : son état est celui
# d'avant, à l'octet hors d'une marque qui nomme ce pod (2 bis, plus bas), et son battement aussi, hors du champ
# `acq_agent_pods_failed`.
# CE QUE LE BATTEMENT EN DIT : `acq_agent_pods` (pods existants : le plus grand de la liste et du statut de la
# ressource, `status.currentNumberScheduled` d'un DaemonSet, `status.replicas` d'un Deployment ; -1 si ni l'un ni
# l'autre n'est lisible) et `acq_agent_pods_read` (pods dont les compteurs ont été lus et retenus). Quand il en
# existe plus que de lus, le message dit combien sont en échec et combien n'ont pas été lus (borne, ou pods
# annoncés par le statut et absents de la liste), et que les compteurs ne sont pas ceux du cluster ; la sévérité
# monte alors à 1 au moins (un pod non lu ne fait jamais descendre la sévérité), et un pod en échec est avoué
# (`acquisition/pods`). Le nombre de pods en échec (coupés par le délai compris) a son champ,
# `acq_agent_pods_failed`, et le message dit en plus combien ont été coupés par le délai. Des sorties lues
# dont le calcul échoue (un compteur non numérique dans l'une d'elles) ne retiennent rien : aucun pod n'est dit lu,
# et le message les dit « lues mais illisibles ». Chaque sortie est validée seule : celle d'un pod qui n'est pas UN
# objet JSON (texte d'un `cscli` ancien, deux objets à la suite) compte ce pod en échec, sans rendre les autres
# illisibles.
# LISTE ILLISIBLE (droit `list` absent, sélecteur à `matchExpressions`, aucun pod listé) : un seul pod est lu, par
# la ressource, comme avant, et le message le dit ; ce pod est en échec (`acq_agent_pods_failed` à 1) quand sa sortie
# n'est pas retenue. Ces trois champs sont absents hors de ces modes : en hôte natif, en Docker et sous `PLUME_CSCLI`,
# un seul processus porte l'acquisition, et le nombre de pods n'y a pas de sens.
# CE QUI N'EST PAS TENU : le sélecteur peut désigner des pods d'une autre charge portant les mêmes étiquettes ; rien
# n'est mesuré sur une installation réelle à plusieurs pods.
#
# LA DIFFÉRENCE SE CALCULE CONTRE L'ÉTAT LOCAL DU CAPTEUR (`$STATE/crowdsec-acquisition.json`), mis en
# attente et écrit APRÈS la publication, comme les filigranes des autres capteurs. Les compteurs
# repartent de zéro au redémarrage de l'agent : un compteur qui DIMINUE est un redémarrage, et la
# différence de cette source vaut alors sa valeur courante — jamais un négatif. Une source neuve part
# de zéro. Au premier passage (aucun état, ou état illisible), les différences valent -1 (inconnues).
#
# VERDICT `acq_verdict` : `lit` · `premier_passage` (aucun état, et au moins une ligne lue depuis le
# démarrage de l'agent) · `aucune_lecture` · `aucune_analyse` · `aucune_source` · `illisible`, et depuis
# `P10.32-k` `tout_en_liste_blanche` · `surtout_liste_blanche` · `en_liste_blanche_sous_le_seuil` (plus bas). Les
# quatre de la première ligne après `premier_passage`, et `tout_en_liste_blanche`, sont un REFUS DE CONCLURE :
# l'absence d'alerte ne prouve plus rien. Ils partent par le canal déjà livré
# (`plume_lecture_partielle`, donc `de-collector-unavailable`), relèvent la sévérité du battement à 3,
# et n'avancent PAS l'état. Une source isolée figée alors que d'autres lisent — typiquement le fichier
# d'un ancien pod, que l'agent garde jusqu'à son redémarrage — est NOMMÉE dans `acq_frozen_sources`,
# sans alerte : elle n'aveugle pas le moteur. AU PREMIER PASSAGE AUSSI : faute d'état, il n'y a pas de
# différence, mais une source qui n'a lu AUCUNE ligne depuis le démarrage de l'agent alors que d'autres lisent
# est la même acquisition à zéro ligne — elle était tue jusqu'au passage suivant (`P10.32-g`), elle est nommée.
# `aucune_analyse` : des lignes lues, mais AUCUNE analysée ni écartée par liste blanche sur l'intervalle
# (au premier passage : depuis le démarrage) — parseur cassé, format de journal changé. Rien n'atteint
# les scénarios : c'est le même aveuglement que l'absence de lecture. Le jugement porte sur les totaux ;
# UNE source dont le parseur est cassé parmi d'autres qui analysent n'est pas un refus (le moteur détecte
# sur les autres), mais elle n'est plus tue : une source qui a LU des lignes et n'en a analysé ni écarté
# par liste blanche AUCUNE sur la même base (l'intervalle, ou depuis le démarrage au premier passage ; la
# valeur courante après une remise à zéro), pendant que le total analysé n'est pas nul, est NOMMÉE dans
# `acq_unparsed_sources` (bornée à 100, comme `acq_frozen_sources`). Le verdict reste celui des totaux
# (`lit`, `premier_passage`, ou un verdict de liste blanche) : il dit que des lignes atteignent les
# scénarios, ce qui reste vrai. La RÉSERVE est portée à côté : la sévérité du battement monte à 1 au moins
# et le message dit qu'une source lit sans rien analyser — sans aveu par le canal de couverture et sans
# retenir l'état, comme une source figée (nommée, sans refus), mais une sévérité de plus qu'elle : les
# lignes d'une source figée sont lues ailleurs (le fichier du nouveau pod), celles d'une source non
# analysée ne le sont nulle part. Une source qui ne lit rien n'est pas ce cas (c'est `acq_frozen_sources`).
# Le champ est ABSENT quand la liste est vide : le battement d'un hôte dont toutes les sources analysent
# reste celui d'avant, à l'octet — hors du mode `exec` kube, où les deux champs de pods s'ajoutent toujours.
# LE COÛT EST NOMMÉ : une installation réellement sans trafic pendant un intervalle entier refusera de
# conclure ; la dédup horaire du canal en borne le volume, et c'est exact — rien n'a été observé. Pour
# `tout_en_liste_blanche`, ce coût était payé à CHAQUE passage (mesuré : sévérité 3, aveu horaire,
# sur un site dont un CDN arrête les robots) ; il ne l'est plus qu'au-delà du seuil de durée. LE PRIX DE CE
# SEUIL, DIT : pendant jusqu'à 24 h (par défaut), un moteur réellement aveuglé par un mandataire ne refuse pas —
# il le dit en sévérité 1, avec la répartition qui nomme la liste privée. Une mise à niveau ou un horodatage
# perdu repartent de zéro : la durée réelle peut être plus longue que celle dite.
# P10.32-k — LIRE N'EST PAS DÉTECTER QUAND LA LISTE BLANCHE ABSORBE TOUT. Derrière un mandataire ou un
# tunnel, l'adresse cliente que CrowdSec lit dans le journal est celle du RELAIS — une adresse privée — et
# la liste blanche des adresses privées écarte la ligne avant les scénarios. Le moteur lit, analyse, et ne
# peut rien détecter ; `lit` se lisait comme du calme. Deux verdicts de plus, sur la même base que les
# autres (l'intervalle, ou depuis le démarrage au premier passage) :
# DEUX FORMES DE COMPTAGE, DÉPARTAGÉES PAR `reads`. Selon la version, une ligne en liste blanche est comptée
# PARMI les analysées (`whitelisted` ⊆ `parsed`, et `reads` = `parsed` + `unparsed`) ou À CÔTÉ d'elles
# (`reads` = `parsed` + `unparsed` + `whitelisted`). Dès qu'il y a des lignes en liste blanche, `reads` les
# distingue : `reads` >= `parsed` + `unparsed` + `whitelisted` est la forme disjointe. On en tire les lignes
# analysées HORS liste blanche (`parsed`, ou `parsed` - `whitelisted`) et le total analysé (`parsed` +
# `whitelisted`, ou `parsed`) ; un échantillon incohérent (plus d'écartées que d'analysées dans la forme
# incluse) est borné par max(analysées, écartées), donc à 100 %.
#   `tout_en_liste_blanche` — des lignes en liste blanche, AUCUNE analysée hors liste blanche, et aucune
#     versée à un scénario (`pour` nul ; une ligne versée prouve que la détection reçoit quelque chose, même
#     quand les compteurs se décalent d'un relevé à l'autre), DEPUIS AU MOINS `PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES`
#     (défaut 24, 0 = dès le premier passage). REFUS DE CONCLURE, même canal, même sévérité que les quatre
#     autres ; cause fermée `forme_inconnue`, et la cause DITE suit la répartition par liste blanche (2 ter) :
#     mandataire seulement si tout part dans `crowdsecurity/whitelists`. La durée est dite.
#   `en_liste_blanche_sous_le_seuil` — le même constat depuis MOINS que ce seuil : sévérité 1, durée, seuil,
#     répartition et cause dans le message, AUCUN aveu, et l'état N'AVANCE PAS (la fenêtre continue de courir,
#     le refus part au seuil sans attendre d'autre signal).
#     SAUF horodatage absent ou illisible qui ne peut pas s'inscrire (état non inscriptible, 2 quater) : la
#     durée ne courrait jamais, le verdict reste `tout_en_liste_blanche` (refus, sévérité 3, aveu) AVANT le
#     seuil, et l'échec d'écriture est avoué (`etat/horodatage`).
#   `surtout_liste_blanche` — la part en liste blanche (écartées / total analysé) ATTEINT le seuil
#     `PLUME_CROWDSEC_WHITELIST_SHARE_MAX` : le moteur détecte encore sur le reste, ce n'est pas un refus ;
#     la sévérité du battement monte à 2 et le message nomme la cause probable. L'état avance.
# CE QUE CES VERDICTS NE VOIENT PAS : ils jugent les TOTAUX de toutes les sources. Une source entièrement en
# liste blanche au milieu d'autres qui détectent laisse le verdict à `lit` ; seul son détail (`acquisition`,
# `whitelisted` et `parsed` de la source) le montre (elle a été analysée : `acq_unparsed_sources` ne la nomme pas).
# La part est dite dans le MESSAGE du battement, à chaque passage où elle se calcule : un champ neuf doit
# entrer dans l'inventaire de collecte du démon (`daemon/src/collected.rs`), que ce changement ne touche
# pas ; `acq_whitelisted(_delta)` et `acq_parsed(_delta)`, déjà émis, la portent en chiffres.
# Le détail par source (`acquisition`) et `acq_frozen_sources` sont bornés à 100 entrées chacun (le
# roulement des pods multiplie les fichiers de conteneur) ; `acq_sources` porte le compte réel et les
# totaux couvrent TOUTES les sources.
# CE QUE LA BORNE COÛTE EN STOCKAGE — CALCULÉ, pas relevé. Une entrée du détail pèse environ 200 octets
# plus le nom de sa source ; pour des noms de 100 à 160 caractères (fichiers de conteneur), le détail
# plein fait de 30 à 36 Ko et `acq_frozen_sources` pleine de 10 à 16 Ko, soit au pire de 40 à 52 Ko par
# battement. Au rythme du minuteur livré (`plume-crowdsec.timer`, toutes les 5 min, 288 passages par
# jour), c'est de 11 à 15 Mio par jour et par hôte avant compression, à multiplier par la rétention du
# central. Une installation à quelques sources reste de l'ordre de 0,4 Ko par source et par battement.
ACQ_STATE="$STATE/crowdsec-acquisition.json"
acq_verdict=illisible; acq_cause=source_illisible
acq_n=-1; acq_r=-1; acq_p=-1; acq_u=-1; acq_po=-1; acq_w=-1
acq_dr=-1; acq_dp=-1; acq_du=-1; acq_dpo=-1; acq_dw=-1
acq_reset=false; acq_frozen='[]'; acq_unparsed='[]'; acq_detail='[]'; acq_etat=''; acq_part=-1
acq_diff=true; acq_sans_base=''; acq_jamais_lus=''; acq_hors_etat=''; acq_disparus=''; acq_disparus_n=0
acq_neufs=''; acq_neufs_n=0; acq_retires=0; acq_gardes='[]'; acq_seul_parti=''
# Une sortie de `cscli` est ramenée à UN objet JSON compact avant d'entrer dans l'objet `{"pods":{…}}` que lit le
# calcul : deux valeurs à la suite, un tableau ou une sortie vide sont une forme inconnue, jamais une entrée de plus.
cs_objet() { jq -c -s 'if length == 1 and (.[0] | type) == "object" then .[0] else error("forme") end' 2>/dev/null; }
# Borne de pods lus par passage (une exécution chacun) : un ordre de grandeur de conception — un parc de quelques
# nœuds est lu en entier, un grand parc ne fait pas d'un passage de cinq minutes une rafale d'exécutions.
CS_PODS_BORNE=16
# Borne de l'état d'acquisition, en pods (lus, en échec, non lus) : un ordre de grandeur de conception, quatre fois
# la borne de lecture. Au-delà, l'état des pods non lus les plus loin dans l'ordre des noms est retiré, et c'est dit.
CS_ETAT_PODS_BORNE=64
cs_pods_ref=''; cs_pods_kube=''; cs_pods_c=''; cs_pods_de=''
if [ "$CS_AGENT_PAR_KUBE" -eq 1 ]; then cs_pods_ref=$AGENT_REF; cs_pods_kube=$KUBE; cs_pods_c="-c $ALOG_C"; cs_pods_de="de l'agent"
elif [ "$CS_LAPI_PAR_KUBE" -eq 1 ]; then cs_pods_ref="deploy/$LAPI"; cs_pods_kube=$CS_LAPI_KUBE; cs_pods_de="de la LAPI"
fi
cs_pods=-1; cs_pods_liste=0; cs_pods_lus=0; cs_pods_ko=0; cs_pods_coupes=0; cs_pods_noms=''; cs_pods_json=''
cs_liste_json=''; cs_seul=''; cs_attente_json=''
if [ -n "$cs_pods_ref" ]; then
  case "$cs_pods_ref" in ds/*) _q='.status.currentNumberScheduled' ;; *) _q='.status.replicas' ;; esac
  _sel=''
  # shellcheck disable=SC2086
  _rc=0; _x=$(_borne $cs_pods_kube -n "$NS" get "$cs_pods_ref" -o json 2>/dev/null) || _rc=$?
  if cs_coupe "$_rc"; then _cs_delai="$_cs_delai pods/ressource"; fi
  if [ "$_rc" -eq 0 ]; then
    _c=$(printf '%s' "$_x" | jq -r "$_q // empty" 2>/dev/null) || _c=''
    case "$_c" in ''|*[!0-9]*) ;; *) cs_pods=$_c ;; esac
    # shellcheck disable=SC2016
    _sel=$(printf '%s' "$_x" | jq -r '.spec.selector | if ((.matchExpressions // []) | length) > 0 then empty
        else (.matchLabels // {}) | to_entries | map("\(.key)=\(.value)") | join(",") end' 2>/dev/null) || _sel=''
    case "$_sel" in *[!A-Za-z0-9._/=,-]*) _sel='' ;; esac
  fi
  # shellcheck disable=SC2086
  _rc=1; [ -z "$_sel" ] || { _rc=0; _x=$(_borne $cs_pods_kube -n "$NS" get pods -l "$_sel" -o json 2>/dev/null) || _rc=$?; }
  if cs_coupe "$_rc"; then _cs_delai="$_cs_delai pods/liste"; fi
  if [ "$_rc" -eq 0 ]; then
    cs_pods_noms=$(printf '%s' "$_x" | jq -r '[.items[] | select(.status.phase != "Succeeded" and .status.phase != "Failed")
        | .metadata.name | strings] | sort | .[]' 2>/dev/null) || cs_pods_noms=''
    # Les pods `Pending` (aucun conteneur démarré : aucun compteur ne peut précéder ce passage) sont nommés à part.
    _att=$(printf '%s' "$_x" | jq -r '[.items[] | select(.status.phase == "Pending") | .metadata.name | strings] | .[]' 2>/dev/null) || _att=''
    for _p in $cs_pods_noms; do
      case "$_p" in *[!a-z0-9.-]*) cs_pods_noms=''; cs_pods_liste=0; cs_liste_json=''; break ;; esac
      cs_pods_liste=$((cs_pods_liste + 1)); cs_liste_json="$cs_liste_json${cs_liste_json:+,}\"$_p\""
    done
    for _p in $_att; do
      [ -n "$cs_liste_json" ] || break
      case "$_p" in *[!a-z0-9.-]*) continue ;; esac
      cs_attente_json="$cs_attente_json${cs_attente_json:+,}\"$_p\""
    done
  fi
  # shellcheck disable=SC2086
  if [ "$cs_pods_liste" -gt 0 ]; then
    _i=0
    for _p in $cs_pods_noms; do
      _i=$((_i + 1))
      [ "$_i" -le "$CS_PODS_BORNE" ] || break
      if [ "$cs_pods_liste" -gt 1 ]; then _k=$_p; else _k=''; cs_seul=$_p; fi
      _rc=0; _r=$(_borne $cs_pods_kube -n "$NS" exec "pod/$_p" $cs_pods_c -- cscli metrics -o json 2>/dev/null) || _rc=$?
      if [ "$_rc" -eq 0 ] && _o=$(printf '%s' "$_r" | cs_objet) && [ -n "$_o" ]; then
        cs_pods_lus=$((cs_pods_lus + 1)); cs_pods_json="$cs_pods_json${cs_pods_json:+,}\"$_k\":$_o"
      else
        cs_pods_ko=$((cs_pods_ko + 1))
        if cs_coupe "$_rc"; then cs_pods_coupes=$((cs_pods_coupes + 1)); fi
      fi
    done
    [ "$cs_pods" -ge "$cs_pods_liste" ] || cs_pods=$cs_pods_liste
    [ "$cs_pods_ko" -eq 0 ] || _cs_ko="$_cs_ko acquisition/pods"
    [ "$cs_pods_coupes" -eq 0 ] || _cs_delai="$_cs_delai acquisition/pods"
  fi
fi
acq_lu=0; acq_in=''
if [ "$cs_pods_liste" -gt 0 ]; then
  if [ "$cs_pods_lus" -gt 0 ]; then acq_lu=1; acq_in="{\"pods\":{$cs_pods_json}}"; fi
else
  # Une coupure n'est pas retentée par le repli `metrics -o json` : c'est le même processus qui ne rend pas.
  _rc=0; acq_raw=$(cscli_agent metrics show acquisition -o json 2>/dev/null) || _rc=$?
  if [ "$_rc" -ne 0 ] && ! cs_coupe "$_rc"; then _rc=0; acq_raw=$(cscli_agent metrics -o json 2>/dev/null) || _rc=$?; fi
  if [ "$_rc" -eq 0 ]; then
    acq_lu=1
    if _o=$(printf '%s' "$acq_raw" | cs_objet) && [ -n "$_o" ]; then acq_in="{\"pods\":{\"\":$_o}}"; fi
  elif cs_coupe "$_rc"; then
    _cs_ko="$_cs_ko acquisition"; _cs_delai="$_cs_delai acquisition"
  fi
fi
# LA FORME DE L'ÉTAT ET L'ENSEMBLE DES PODS (P10.32-g, restes de la lecture par pod). La clé d'état est `<pod> <source>`
# au-delà d'un pod, la source seule pour un pod unique ou un processus unique. Chaque pod lu reçoit une BASE :
#   `nue`     — lecture sans clé de pod, état sous la source seule : la règle d'avant, à l'octet (pour le pod unique lu
#               par la liste : c'est le pod que nomme la marque de l'état, ou l'état n'a pas de marque) ;
#   `connu`   — l'état porte des compteurs de ce pod (pour un pod unique lu par la liste, sous `<pod> <source>` quand
#               l'état est par pod : le passage de plusieurs pods à un seul garde la base du pod restant) ;
#   `neuf`    — l'état est par pod et ne connaît pas ce pod, ou le pod unique lu par la liste n'est pas celui que nomme
#               la marque ` pod-unique <pod>` de l'état sous la source seule (pod recréé sous un autre nom) : ses lignes
#               sont neuves, comptées depuis zéro, et c'est dit ; le pod de la marque est dit disparu ;
#   SANS BASE — l'état ne permet pas d'attribuer un cumul à ce pod sans deviner : état d'un pod unique à l'ancienne
#               forme quand plusieurs pods sont lus (lequel était-ce ?), état par pod quand la lecture n'a pas de nom
#               de pod (liste illisible, ou hors cluster), pod déjà listé mais jamais lu (marque `<pod> ` de l'état),
#               pod absent d'un état tronqué (marque ` tronque`). Un seul pod sans base suffit : CE PASSAGE NE CALCULE
#               AUCUNE DIFFÉRENCE (verdict, différences et message d'un premier passage) et dit pourquoi, puis l'état
#               est posé dans la forme du passage. Compter le cumul comme neuf fabriquerait des lignes déjà lues ; ne
#               l'exclure que de la somme laisserait un refus `aucune_lecture` bloquer l'état sur un pod qui lit.
# L'ÉTAT GARDÉ : les compteurs des pods lus, plus, pour chaque pod LISTÉ mais non lu (en échec, coupé, au-delà de la
# borne), ses entrées d'état telles quelles, ou à défaut une marque `<pod> ` (pod existant, jamais lu) ; un pod qui
# n'est plus listé perd ses entrées. Un pod `Pending` sans entrée d'état ne reçoit PAS de marque : aucun conteneur n'y
# a démarré, aucun compteur ne précède ce passage, et lu au suivant il est neuf (compté depuis zéro, dit) ; marqué, un
# roulement de pods coûterait un passage sans différence par pod recréé. Au plus `CS_ETAT_PODS_BORNE` pods : les pods
# lus d'abord, puis les non lus par ordre de nom ; ce qui dépasse est retiré, dit, et l'état porte la marque ` tronque` pour qu'un pod retiré, lu plus
# tard, ne soit pas pris pour un pod neuf. Un pod lu au passage précédent (état tenu) et absent de la liste est dit
# disparu : les totaux baissent de son cumul, ce n'est pas une remise à zéro du moteur (`acq_counters_reset` ne
# bouge pas). LE POD UNIQUE LU PAR LA LISTE EST NOMMÉ DANS L'ÉTAT par la marque ` pod-unique <pod>` posée à côté de ses
# compteurs, qui restent sous la source seule : recréé sous un autre nom, il est traité comme au-delà d'un pod (le pod
# parti et le pod neuf nommés, ses lignes comptées depuis zéro, `acq_counters_reset` faux), et la répartition par liste
# blanche du pod neuf part de zéro elle aussi ; le même pod dont les compteurs baissent reste une remise à zéro. Un état
# sans marque (posé avant elle) ne dit pas quel pod il tenait : ce passage-là garde la règle d'avant, sans nom inventé,
# et pose la marque. Une lecture sans nom de pod (par la ressource, ou hors cluster) ne lit ni ne pose de marque.
# Ces marques sont des objets vides : la validation de l'état les admet, un capteur d'avant les ignore.
if [ "$acq_lu" -eq 1 ]; then
  acq_prev=null
  if [ -r "$ACQ_STATE" ]; then
    acq_prev=$(jq -c 'if type == "object" and all(.[]; type == "object" and all(.[]; type == "number")) then . else null end' "$ACQ_STATE" 2>/dev/null) || acq_prev=null
    [ -n "$acq_prev" ] || acq_prev=null
  fi
  # Entrée : `{"pods": {<pod>: <sortie de cscli>}}`, la clé de pod vide quand un seul processus est lu (`$seul` nomme
  # alors le pod unique lu par la liste). Les différences se calculent PAR POD et par source, contre la base du pod,
  # puis s'agrègent par source, dans l'ordre où les sources apparaissent.
  # shellcheck disable=SC2016
  if [ -n "$acq_in" ] && acq_out=$(printf '%s' "$acq_in" | jq -c --argjson prev "$acq_prev" --argjson seuil "$CS_WL_SEUIL" \
      --argjson liste "[$cs_liste_json]" --arg seul "$cs_seul" --argjson borne "$CS_ETAT_PODS_BORNE" \
      --argjson attente "[$cs_attente_json]" '
      def n: if . == null then 0 elif type == "number" then . else error("compteur non numerique") end;
      def noms: map(select(test("^[a-z0-9.-]+$"))) | (.[:10] | join(", ")) + (if length > 10 then ", +\(length - 10) autre(s)" else "" end);
      ["reads","parsed","unparsed","pour","whitelisted"] as $K
      | if type != "object" or (.pods | type) != "object" then error("forme") else . end
      | ($prev | type == "object") as $obj
      | (if $obj then [$prev | keys_unsorted[]] else [] end) as $pk
      | ([$pk[] | select(contains(" ") | not)] | length > 0) as $nue
      | [ $pk[] | select(contains(" ")) | index(" ") as $i | {pod: .[:$i], reste: .[$i + 1:]} ] as $pc
      | ([ $pc[] | select(.pod != "" and .reste != "") | .pod ] | unique) as $p_cpt
      | ([ $pc[] | select(.pod != "" and .reste == "") | .pod ] | unique) as $p_marque
      | any($pc[]; .pod == "" and .reste == "tronque") as $tronque
      | ($nue or ([ $pc[] | select(.pod != "") ] | length) == 0) as $sous_la_source
      | ([ $pc[] | select(.pod == "" and (.reste | startswith("pod-unique "))) | .reste[11:]
           | select(test("^[a-z0-9.-]+$")) ][0] // "") as $seul_marque
      | (if $obj and $sous_la_source and $seul != "" and $seul_marque != "" and $seul_marque != $seul
         then $seul_marque else "" end) as $seul_parti
      | [ .pods | keys_unsorted[] | . as $pod | (if $pod == "" then $seul else $pod end) as $nom
          | {cle: $pod, nom: $nom, base: (
              if ($obj | not) then "aucune"
              elif $pod == "" and $sous_la_source then (if $seul_parti != "" then "neuf" else "nue" end)
              elif $nue then "ancienne_forme"
              elif $nom == "" then "anonyme"
              elif any($p_cpt[]; . == $nom) then "connu"
              elif any($p_marque[]; . == $nom) then "jamais_lu"
              elif $tronque then "hors_etat"
              else "neuf" end)} ] as $bases
      | ($obj and all($bases[]; .base == "nue" or .base == "connu" or .base == "neuf")) as $has
      | [ .pods | to_entries[] | .key as $pod | (if $pod == "" then $seul else $pod end) as $nom
          | ([ $bases[] | select(.cle == $pod) | .base ][0]) as $b
          | .value
          | if type != "object" then error("forme") else . end
          | (.acquisition // {}) as $a
          | if ($a | type) != "object" then error("forme") else . end
          | $a | to_entries[]
          | if (.value | type) != "object" then error("forme") else . end
          | .key as $s | .value as $v
          | (if $pod == "" then $s else "\($pod) \($s)" end) as $cle
          | (reduce $K[] as $k ({}; .[$k] = ($v[$k] | n))) as $c
          | (if $has then (if $b == "nue" then ($prev[$s] // {}) elif $b == "connu" then ($prev["\($nom) \($s)"] // {})
                           else {} end) else null end) as $p
          | ($p != null and any($K[]; $c[.] < ($p[.] // 0))) as $reset
          | {cle: $cle, source: $s, c: $c, reset: $reset,
             d: (reduce $K[] as $k ({}; .[$k] = (if $p == null then -1 elif $reset then $c[$k] else $c[$k] - ($p[$k] // 0) end)))} ] as $e
      | (reduce $e[] as $x ({o: [], v: {}};
           if .v[$x.source] == null then .o += [$x.source] | .v[$x.source] = ($x | {source, c, d, reset})
           else .v[$x.source] |= (.c = (reduce $K[] as $k (.c; .[$k] += $x.c[$k]))
                                  | .d = (if $has then (reduce $K[] as $k (.d; .[$k] += $x.d[$k])) else .d end)
                                  | .reset = (.reset or $x.reset)) end)) as $g
      | [ $g.o[] | $g.v[.] ] as $src
      | (reduce $K[] as $k ({}; .[$k] = ([$src[].c[$k]] | add // 0))) as $tot
      | (reduce $K[] as $k ({}; .[$k] = (if $has then ([$src[].d[$k]] | add // 0) else -1 end))) as $dtot
      | (if $has then $dtot else $tot end) as $b
      | ($b.whitelisted > 0 and $b.reads >= $b.parsed + $b.unparsed + $b.whitelisted) as $disjointe
      | (if $disjointe then $b.parsed else $b.parsed - $b.whitelisted end) as $hors_lb
      | (if $disjointe then $b.parsed + $b.whitelisted else ([$b.parsed, $b.whitelisted] | max) end) as $an
      | (if $an > 0 then (($b.whitelisted * 100 / $an) | floor) else -1 end) as $part
      | (if ($src | length) == 0 then "aucune_source"
         elif ($has | not) then (if $tot.reads == 0 then "aucune_lecture"
                                 elif $tot.parsed == 0 and $tot.whitelisted == 0 then "aucune_analyse"
                                 else "premier_passage" end)
         elif $dtot.reads == 0 then "aucune_lecture"
         elif $dtot.parsed == 0 and $dtot.whitelisted == 0 then "aucune_analyse"
         else "lit" end) as $v0
      | ([ $bases[] | select(.nom != "") | .nom ]) as $lus
      | ([ $liste[] | . as $x | select(any($lus[]; . == $x) | not)
           | select((any($attente[]; . == $x) and (any($pk[]; startswith("\($x) ")) | not)) | not) ] | sort) as $non_lus
      | ($non_lus[:([$borne - ($lus | length), 0] | max)]) as $gardes
      | (($non_lus | length) - ($gardes | length)) as $retires
      | { n: ($src | length), tot: $tot, dtot: $dtot, part: $part,
          reset: any($src[]; .reset),
          verdict: (if ($v0 == "lit" or $v0 == "premier_passage") | not then $v0
                    elif $b.whitelisted > 0 and $hors_lb <= 0 and $b.pour == 0 then "tout_en_liste_blanche"
                    elif $part >= $seuil then "surtout_liste_blanche"
                    else $v0 end),
          frozen: (if $has and $dtot.reads > 0 then [ $src[] | select(.d.reads == 0) | .source ][:100]
                   elif ($has | not) and $tot.reads > 0 then [ $src[] | select(.c.reads == 0) | .source ][:100]
                   else [] end),
          unparsed: (if $b.parsed + $b.whitelisted > 0
                     then [ $src[] | (if $has then .d else .c end) as $x
                            | select($x.reads > 0 and $x.parsed == 0 and $x.whitelisted == 0) | .source ][:100]
                     else [] end),
          detail: [ $src[:100][] | {source} + .c + (.d | with_entries(.key += "_delta")) ],
          diff: $has,
          sans_base: (if $has or ($obj | not) then "" else ([ $bases[] | .base
                       | select(. == "ancienne_forme" or . == "anonyme" or . == "jamais_lu" or . == "hors_etat") ]
                       | unique | join(" ")) end),
          jamais_lus: ([ $bases[] | select(.base == "jamais_lu") | .nom ] | noms),
          hors_etat: ([ $bases[] | select(.base == "hors_etat") | .nom ] | noms),
          disparus: (if ($liste | length) > 0 then [ $p_cpt[] | . as $x | select(any($liste[]; . == $x) | not)
                                                     | select(test("^[a-z0-9.-]+$")) ]
                                                   + (if $seul_parti != "" then [$seul_parti] else [] end) else [] end),
          neufs: (if $has then [ $bases[] | select(.base == "neuf" and .nom != "") | .nom ] else [] end),
          retires: $retires, gardes: $gardes, seul_parti: $seul_parti,
          etat: ((reduce $gardes[] as $q ({};
                    [ $pk[] | select(startswith("\($q) ")) ] as $ks
                    | if ($nue | not) and ($ks | length) > 0 then reduce $ks[] as $k (.; .[$k] = $prev[$k])
                      else .["\($q) "] = {} end))
                 + (if $retires > 0 then {" tronque": {}} else {} end)
                 + (reduce $e[] as $x ({}; .[$x.cle] = $x.c))
                 + (if $seul != "" then {" pod-unique \($seul)": {}} else {} end)) }
      | .disparus_n = (.disparus | length) | .disparus = (.disparus | noms)
      | .neufs_n = (.neufs | length) | .neufs = (.neufs | noms)' 2>/dev/null); then
    # Chaque morceau est RE-VALIDÉ avant d'entrer dans le battement : un `jq` qui rend 0 sans rien
    # écrire (bouchon, binaire tronqué) ne doit ni faire tomber le capteur sous `set -u` ni publier
    # un JSON cassé — c'est une lecture illisible, et elle se dit comme telle.
    _v=$(printf '%s' "$acq_out" | jq -r '.verdict' 2>/dev/null) || _v=''
    _s=$(printf '%s' "$acq_out" | jq -r '[.n, .tot.reads, .tot.parsed, .tot.unparsed, .tot.pour, .tot.whitelisted, .dtot.reads, .dtot.parsed, .dtot.unparsed, .dtot.pour, .dtot.whitelisted, .part, .reset] | map(tostring) | join(" ")' 2>/dev/null) || _s=''
    _fz=$(printf '%s' "$acq_out" | jq -c '.frozen' 2>/dev/null) || _fz=''
    _un=$(printf '%s' "$acq_out" | jq -c '.unparsed' 2>/dev/null) || _un=''
    _dt=$(printf '%s' "$acq_out" | jq -c '.detail' 2>/dev/null) || _dt=''
    _et=$(printf '%s' "$acq_out" | jq -c '.etat' 2>/dev/null) || _et=''
    _f2=$(printf '%s' "$acq_out" | jq -r '[.diff, .disparus_n, .neufs_n, .retires] | map(tostring) | join(" ")' 2>/dev/null) || _f2=''
    _sb=$(printf '%s' "$acq_out" | jq -r '.sans_base' 2>/dev/null) || _sb='?'
    _jl=$(printf '%s' "$acq_out" | jq -r '.jamais_lus' 2>/dev/null) || _jl='?'
    _he=$(printf '%s' "$acq_out" | jq -r '.hors_etat' 2>/dev/null) || _he='?'
    _dp=$(printf '%s' "$acq_out" | jq -r '.disparus' 2>/dev/null) || _dp='?'
    _nf=$(printf '%s' "$acq_out" | jq -r '.neufs' 2>/dev/null) || _nf='?'
    _gd=$(printf '%s' "$acq_out" | jq -c '.gardes' 2>/dev/null) || _gd=''
    _sp=$(printf '%s' "$acq_out" | jq -c '.seul_parti' 2>/dev/null) || _sp=''
    _ok=1
    case "$_v" in lit|premier_passage|aucune_lecture|aucune_analyse|aucune_source|tout_en_liste_blanche|surtout_liste_blanche) ;; *) _ok=0 ;; esac
    case "$_fz" in \[*\]) ;; *) _ok=0 ;; esac
    case "$_un" in \[*\]) ;; *) _ok=0 ;; esac
    case "$_dt" in \[*\]) ;; *) _ok=0 ;; esac
    case "$_et" in \{*\}) ;; *) _ok=0 ;; esac
    case "$_gd" in \[*\]) ;; *) _ok=0 ;; esac
    case "$_sb" in *[!a-z_\ ]*) _ok=0 ;; esac
    # Le pod parti se lit en chaîne JSON : un morceau vide n'est pas « aucun pod parti », il est illisible.
    case "$_sp" in \"*\") _sp=${_sp#\"}; _sp=${_sp%\"} ;; *) _ok=0 ;; esac
    case "$_sp" in *[!a-z0-9.-]*) _ok=0 ;; esac
    for _x in "$_jl" "$_he" "$_dp" "$_nf"; do
      case "$_x" in *[!a-z0-9.,\ +\(\)-]*) _ok=0 ;; esac
    done
    read -r _hd _dpn _nfn _rt _reste2 <<EOF2
$_f2
EOF2
    case "${_hd:-}" in true|false) ;; *) _ok=0 ;; esac
    for _x in "${_dpn:-}" "${_nfn:-}" "${_rt:-}"; do
      case "$_x" in ''|*[!0-9]*) _ok=0 ;; esac
    done
    [ -z "${_reste2:-}" ] || _ok=0
    read -r _n _r _p _u _po _w _dr _dp_ _du _dpo _dw _pt _rs _reste <<EOF2
$_s
EOF2
    for _x in "${_n:-}" "${_r:-}" "${_p:-}" "${_u:-}" "${_po:-}" "${_w:-}" "${_dr:-}" "${_dp_:-}" "${_du:-}" "${_dpo:-}" "${_dw:-}" "${_pt:-}"; do
      case "$_x" in ''|-|*[!0-9-]*|?*-*) _ok=0 ;; esac
    done
    case "${_rs:-}" in true|false) ;; *) _ok=0 ;; esac
    [ -z "${_reste:-}" ] || _ok=0
    if [ "$_ok" -eq 1 ]; then
      acq_verdict=$_v
      acq_n=$_n; acq_r=$_r; acq_p=$_p; acq_u=$_u; acq_po=$_po; acq_w=$_w
      acq_dr=$_dr; acq_dp=$_dp_; acq_du=$_du; acq_dpo=$_dpo; acq_dw=$_dw; acq_reset=$_rs; acq_part=$_pt
      acq_frozen=$_fz; acq_unparsed=$_un; acq_detail=$_dt; acq_etat=$_et
      acq_diff=$_hd; acq_sans_base=$_sb; acq_jamais_lus=$_jl; acq_hors_etat=$_he
      acq_disparus=$_dp; acq_disparus_n=$_dpn; acq_neufs=$_nf; acq_neufs_n=$_nfn; acq_retires=$_rt; acq_gardes=$_gd
      acq_seul_parti=$_sp
      case "$acq_verdict" in
        aucune_source|aucune_lecture) acq_cause=source_absente ;;
        aucune_analyse|tout_en_liste_blanche) acq_cause=forme_inconnue ;;
      esac
    else
      acq_cause=forme_inconnue
    fi
  else
    acq_cause=forme_inconnue
  fi
fi
# ── 2 ter) QUELLE LISTE BLANCHE ÉCARTE (P10.32-k, prolongation). CONSTATÉ en production : le verdict
# `tout_en_liste_blanche` peut être VRAI avec une cause affichée FAUSSE. Les lignes arrivées par un relais
# (adresse privée) partent bien dans `crowdsecurity/whitelists`, mais des sessions authentifiées arrivent avec
# leur adresse PUBLIQUE et partent dans une AUTRE liste blanche : le moteur lit alors les vraies adresses, et
# aucun trafic anonyme n'atteint l'origine (filtré en amont, par exemple par un CDN).
# LA FORME, LUE DANS LES SOURCES DE CROWDSEC (v1.6.8 et v1.7.0, `cmd/crowdsec-cli/climetrics/statwhitelist.go`
# et `store.go`), PAS DEVINÉE : `cscli metrics show whitelists -o json` rend `{"whitelists": {<nœud> : {<raison> :
# {"hits": n, "whitelisted": n}}}}`, tiré des compteurs `cs_node_wl_hits_total` / `cs_node_wl_hits_ok_total`
# (étiquettes `name` = nom du nœud de liste blanche, `reason`) ; `whitelisted` est le compteur même qui alimente
# `whitelisted` de l'acquisition. Repli : la section `whitelists` de `cscli metrics -o json`. v1.6.0 n'a pas
# cette section (`cmd/crowdsec-cli/metrics.go`) : la répartition y est INCONNUE, et dite telle.
# CE QUI N'EST PAS ÉTABLI : aucun `cscli` réel n'est joué ici (la garde le simule à cette forme) ; une liste
# d'autorisation centralisée (`cscli allowlists`, versions récentes) n'est pas comptée par ces compteurs, et on
# ne sait pas, d'après ces seules sources, si elle écarte des lignes avant les scénarios.
# MÊMES RÈGLES QUE L'ACQUISITION, contre `$STATE/crowdsec-whitelists.json` (nœud -> lignes écartées, toutes
# raisons) : compteur qui baisse = redémarrage (différence = valeur courante), nœud neuf à zéro, mis en attente
# avec l'état d'acquisition (donc même fenêtre), chaque morceau re-validé. Sans état lisible (premier passage,
# mise à niveau), la répartition porte sur les totaux depuis le démarrage de l'agent, et le dit. Sur un passage
# où l'acquisition avance mais où la répartition est illisible, l'état vaut `null` : le passage suivant repart
# des totaux plutôt que d'attribuer à la fenêtre des lignes d'avant elle.
# LA CAUSE MANDATAIRE n'est dite QUE si toutes les lignes écartées l'ont été par `crowdsecurity/whitelists` (la
# liste des adresses privées) ; une autre liste qui écarte des lignes prouve que des adresses réelles sont lues.
# Répartition illisible ou vide : « répartition inconnue », et la cause mandataire n'est pas affirmée.
# Le nom d'un nœud est ramené à `[A-Za-z0-9/_.:@-]` (le reste en `?`) et à 80 caractères ; dix nœuds au plus
# sont nommés, le reste compté. CE QUE CELA NE VOIT PAS : la répartition juge les totaux de toutes les sources,
# comme les verdicts.
WL_STATE="$STATE/crowdsec-whitelists.json"
TS_STATE="$STATE/crowdsec-scenarios-atteints.ts"
wl_total=-1; wl_prive=false; wl_base=''; wl_rep=''; wl_etat=null
# Lecture par pod : la répartition vient de la MÊME sortie que l'acquisition (une exécution par pod), clé d'état
# `<pod> <nœud>` au-delà d'un pod ; les entrées des pods listés et non lus que l'état d'acquisition garde sont gardées,
# celles des autres oubliées ; un pod lu dont la sortie n'a pas de section `whitelists` rend la répartition inconnue.
# Le pod unique lu par la liste est retrouvé sous `<pod> <nœud>` quand l'état était par pod. Quand l'acquisition ne
# calcule pas de différence ce passage (pod sans base, plus haut), la répartition non plus : elle porte sur les
# totaux depuis le démarrage, et le dit.
if [ -n "$acq_etat" ]; then
  wl_in=''
  if [ "$cs_pods_liste" -gt 0 ]; then
    wl_in=$acq_in
  else
    _rc=0; _x=$(cscli_agent metrics show whitelists -o json 2>/dev/null) || _rc=$?
    if [ "$_rc" -eq 0 ] && printf '%s' "$_x" | jq -e '(.whitelists | type) == "object"' >/dev/null 2>&1; then
      if _o=$(printf '%s' "$_x" | cs_objet) && [ -n "$_o" ]; then wl_in="{\"pods\":{\"\":$_o}}"; fi
    elif cs_coupe "$_rc"; then
      _cs_ko="$_cs_ko listes-blanches"; _cs_delai="$_cs_delai listes-blanches"
    else
      _rc=0; _x=$(cscli_agent metrics -o json 2>/dev/null) || _rc=$?
      if [ "$_rc" -eq 0 ]; then
        if _o=$(printf '%s' "$_x" | cs_objet) && [ -n "$_o" ]; then wl_in="{\"pods\":{\"\":$_o}}"; fi
      elif cs_coupe "$_rc"; then
        _cs_ko="$_cs_ko listes-blanches"; _cs_delai="$_cs_delai listes-blanches"
      fi
    fi
  fi
  wl_prev=null
  if [ -r "$WL_STATE" ]; then
    wl_prev=$(jq -c 'if type == "object" and all(.[]; type == "number") then . else null end' "$WL_STATE" 2>/dev/null) || wl_prev=null
    [ -n "$wl_prev" ] || wl_prev=null
  fi
  # shellcheck disable=SC2016
  if [ -n "$wl_in" ] && wl_out=$(printf '%s' "$wl_in" | jq -c --argjson prev "$wl_prev" --argjson garde "$acq_gardes" \
      --arg seul "$cs_seul" --argjson diff "$acq_diff" --arg parti "$acq_seul_parti" '
      def n: if . == null then 0 elif type == "number" and . >= 0 then floor else error("compteur") end;
      if type != "object" or (.pods | type) != "object" then error("forme") else . end
      | [ .pods | to_entries[] | .key as $pod | .value
          | if type != "object" or (.whitelists | type) != "object" then error("forme") else . end
          | .whitelists | to_entries[]
          | if (.value | type) != "object" then error("forme") else . end
          | {pod: $pod, cle: (if $pod == "" then .key else "\($pod) \(.key)" end), nom: .key,
             c: ([ .value[] | if type != "object" then error("forme") else (.whitelisted | n) end ] | add // 0)} ] as $l
      | ($prev | type == "object") as $obj
      | ($obj and $diff) as $has
      | ($obj and any($prev | keys[]; contains(" "))) as $par_pod
      | [ $l[] | (if ($has | not) or (.pod == "" and $parti != "") then null
                  else $prev[(if .pod == "" and $seul != "" and $par_pod then "\($seul) \(.nom)" else .cle end)] end) as $p
          | . + {d: (if $p == null or .c < $p then .c else .c - $p end)} ] as $x
      | ([ $x | group_by(.nom)[] | {nom: .[0].nom, d: (map(.d) | add)} | select(.d > 0) ] | sort_by(-.d, .nom)) as $nz
      | { total: ([ $nz[].d ] | add // 0),
          prive: (($nz | length) > 0 and all($nz[]; .nom == "crowdsecurity/whitelists")),
          base: (if $has then "fenetre" else "demarrage" end),
          rep: ([ $nz[:10][] | "\(.nom | gsub("[^A-Za-z0-9/_.:@-]"; "?") | .[:80]) : \(.d)" ] | join(", ")
                + (if ($nz | length) > 10 then ", +\(($nz | length) - 10) autre(s)" else "" end)),
          etat: ((if $obj then ($prev | with_entries(select((.key | contains(" "))
                                                         and ((.key | split(" ")[0]) as $pp | any($garde[]; . == $pp)))))
                  else {} end)
                 + (reduce $l[] as $e ({}; .[$e.cle] = $e.c))) }' 2>/dev/null); then
    _wt=$(printf '%s' "$wl_out" | jq -r '.total' 2>/dev/null) || _wt=''
    _wp=$(printf '%s' "$wl_out" | jq -r '.prive' 2>/dev/null) || _wp=''
    _wb=$(printf '%s' "$wl_out" | jq -r '.base' 2>/dev/null) || _wb=''
    _wr=$(printf '%s' "$wl_out" | jq -r '.rep' 2>/dev/null) || _wr=''
    _we=$(printf '%s' "$wl_out" | jq -c '.etat' 2>/dev/null) || _we=''
    _ok=1
    case "$_wt" in ''|*[!0-9]*) _ok=0 ;; esac
    case "$_wp" in true|false) ;; *) _ok=0 ;; esac
    case "$_wb" in fenetre|demarrage) ;; *) _ok=0 ;; esac
    case "$_wr" in *[!A-Za-z0-9/_.:@?,\ +\(\)-]*) _ok=0 ;; esac
    case "$_we" in \{*\}) ;; *) _ok=0 ;; esac
    if [ "$_ok" -eq 1 ]; then
      wl_total=$_wt; wl_prive=$_wp; wl_base=$_wb; wl_rep=$_wr; wl_etat=$_we
    fi
  fi
fi
# La cause, choisie sur la répartition : `mandataire`, `vraies_adresses` ou `repartition_inconnue`.
if [ "$wl_total" -gt 0 ] 2>/dev/null; then
  if [ "$wl_prive" = true ]; then cs_variante=mandataire; else cs_variante=vraies_adresses; fi
  if [ "$wl_base" = fenetre ]; then cs_rep_txt="répartition des lignes écartées sur la fenêtre : $wl_rep"; cs_rep_a="repartition des lignes ecartees sur la fenetre : $wl_rep"
  else cs_rep_txt="répartition des lignes écartées depuis le démarrage de l'agent : $wl_rep"; cs_rep_a="repartition des lignes ecartees depuis le demarrage de l'agent : $wl_rep"; fi
else
  cs_variante=repartition_inconnue; cs_rep_txt="répartition inconnue"; cs_rep_a="repartition inconnue"
fi
# ── 2 quater) DURÉE AU LIEU D'UN CRI PAR PASSAGE. `$TS_STATE` porte l'horodatage du dernier passage où l'état
# d'acquisition a AVANCÉ — donc où des lignes ont atteint les scénarios : il est mis en attente AVEC cet état.
# Un refus ne l'avance pas : la fenêtre court depuis ce passage-là. Absent ou illisible (mise à niveau, premier
# passage, horloge revenue en arrière), il est posé au passage qui le constate et la durée part de là, dite comme
# telle — elle peut être plus longue. Sous `PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES` : verdict
# `en_liste_blanche_sous_le_seuil`, NON refusant, l'état d'acquisition N'AVANCE PAS.
# HORODATAGE QUI NE PEUT PAS SE POSER (état non inscriptible) : la durée ne court jamais — elle repartirait de
# zéro à chaque passage et le refus ne partirait JAMAIS. Le verdict reste donc `tout_en_liste_blanche`
# (refus, sévérité 3, aveu), aussi sévère qu'avant le seuil, et la cause est dite ; l'échec d'écriture est avoué
# en plus (`etat/horodatage`).
cs_duree=-1; cs_duree_posee=0; cs_ts_ko=0; cs_duree_m="durée inconnue"; cs_duree_a="duree inconnue"
if [ "$acq_verdict" = tout_en_liste_blanche ]; then
  _t=$(cat "$TS_STATE" 2>/dev/null) || _t=''
  case "$_t" in ''|0?*|*[!0-9]*|?????????????*) _t='' ;; esac
  if [ -n "$_t" ] && [ "$_t" -le "$ts" ]; then
    cs_duree=$((ts - _t))
  else
    cs_duree=0; cs_duree_posee=1
    if _tt=$(mktemp "$STATE/.crowdsec-scenarios.XXXXXX" 2>/dev/null) && printf '%s' "$ts" > "$_tt"; then
      state_stage_file "$_tt" "$TS_STATE"
    else
      _cs_ko="$_cs_ko etat/horodatage"; cs_ts_ko=1
    fi
  fi
  if [ "$cs_ts_ko" -eq 0 ] && [ "$CS_SANS_SCEN_H" -gt 0 ] && [ "$cs_duree" -lt $((CS_SANS_SCEN_H * 3600)) ]; then
    acq_verdict=en_liste_blanche_sous_le_seuil
  fi
fi
if [ "$cs_duree" -ge 0 ]; then
  cs_duree_txt="$((cs_duree / 3600)) h $(printf '%02d' $(((cs_duree % 3600) / 60))) min"
  if [ "$cs_ts_ko" -eq 1 ]; then
    cs_duree_m="horodatage non inscriptible dans l'état du capteur : la durée sans ligne aux scénarios ne peut pas courir, refus sans attendre le seuil ($CS_SANS_SCEN_H h)"
    cs_duree_a="horodatage non inscriptible dans l'etat du capteur : la duree sans ligne aux scenarios ne peut pas courir, refus sans attendre le seuil ($CS_SANS_SCEN_H h)"
  elif [ "$cs_duree_posee" -eq 1 ]; then
    cs_duree_m="aucune ligne n'atteint les scénarios depuis ce passage (horodatage absent — mise à niveau ou premier passage — posé maintenant : la durée part d'ici, la durée réelle peut être plus longue), seuil $CS_SANS_SCEN_H h"
    cs_duree_a="aucune ligne aux scenarios depuis ce passage (horodatage absent, pose maintenant : la duree part d'ici et peut etre plus longue), seuil $CS_SANS_SCEN_H h"
  else
    cs_duree_m="aucune ligne n'atteint les scénarios depuis $cs_duree_txt, seuil $CS_SANS_SCEN_H h"
    cs_duree_a="aucune ligne aux scenarios depuis $cs_duree_txt, seuil $CS_SANS_SCEN_H h"
  fi
fi
case "$acq_verdict" in
  lit|premier_passage|surtout_liste_blanche)
    acq_refus=0
    # Un état qu'on ne peut pas poser ne coupe PAS le battement (son silence lèverait MUET) : il est avoué.
    # L'horodatage et la répartition sont mis en attente AVEC lui : même fenêtre, même passage.
    if acq_tmp=$(mktemp "$STATE/.crowdsec-acquisition.XXXXXX" 2>/dev/null) && printf '%s' "$acq_etat" > "$acq_tmp"; then
      state_stage_file "$acq_tmp" "$ACQ_STATE"
      if _tt=$(mktemp "$STATE/.crowdsec-scenarios.XXXXXX" 2>/dev/null) && printf '%s' "$ts" > "$_tt"; then
        state_stage_file "$_tt" "$TS_STATE"
      else
        _cs_ko="$_cs_ko etat/horodatage"
      fi
      if _wt=$(mktemp "$STATE/.crowdsec-whitelists.XXXXXX" 2>/dev/null) && printf '%s' "$wl_etat" > "$_wt"; then
        state_stage_file "$_wt" "$WL_STATE"
      else
        _cs_ko="$_cs_ko etat/listes-blanches"
      fi
    else
      _cs_ko="$_cs_ko etat/acquisition"
    fi ;;
  en_liste_blanche_sous_le_seuil) acq_refus=0 ;;
  *) acq_refus=1 ;;
esac
# âge de la dernière alerte (informatif, -1 si indéterminable / pas de `date -d`).
last_age=-1
last_created=$(printf '%s' "$raw" | jq -r '[ .[].created_at // empty ] | max // empty' 2>/dev/null || echo '')
if [ -n "$last_created" ]; then
  le=$(date -d "$last_created" +%s 2>/dev/null || echo '')
  [ -n "$le" ] && last_age=$((ts - le))
fi
ar=false; [ "$agent_ready" -eq 1 ] && ar=true
lo=false; [ "$lapi_ok" -eq 1 ] && lo=true
# sévérité : 0 (info) si sain ; 4 si scénarios cassés ; 3 si agent injoignable (transitoire possible -> le
# vrai « moteur mort » est attrapé par l'alerte MUET du collecteur CONTINU crowdsec-health).
if [ "$agent_ready" -eq 0 ]; then
  hsev=3; hmsg="CrowdSec INJOIGNABLE: agent non interrogeable"
elif [ "$scen_broken" -gt 0 ] 2>/dev/null; then
  hsev=4; hmsg="CrowdSec DÉGRADÉ: $scen_broken erreur(s) de chargement / $scen_loaded scénarios"
elif [ "$scen_broken" -lt 0 ] 2>/dev/null; then
  hsev=0; hmsg="CrowdSec santé: $scen_loaded scénarios (chargement inconnu — log agent inaccessible)"
else
  hsev=0; hmsg="CrowdSec santé: $scen_loaded scénarios, 0 erreur de chargement"
fi
# P10.32-g — un moteur qui ne lit rien ne prouve rien par son silence : la sévérité monte à 3 au moins.
# P10.32-k — les deux verdicts de liste blanche nomment la cause probable, que l'exploitant corrige à la
# source (faire lire à CrowdSec l'adresse du client, pas celle du relais).
# P10.32-k (prolongation) — la cause suit la répartition (2 ter) : mandataire seulement si TOUT part dans la liste
# des adresses privées.
case "$cs_variante" in
  mandataire)
    cs_cause_lb="cause probable : l'adresse cliente que CrowdSec lit est privée (celle d'un mandataire ou d'un tunnel) et la liste blanche des adresses privées l'écarte"
    cs_cause_a="cause probable : l'adresse cliente que CrowdSec lit est privee (celle d'un mandataire ou d'un tunnel) et la liste blanche des adresses privees l'ecarte" ;;
  vraies_adresses)
    cs_cause_lb="cause : le moteur lit les vraies adresses (une liste blanche autre que celle des adresses privées a écarté des lignes)"
    cs_cause_a="cause : le moteur lit les vraies adresses (une liste blanche autre que celle des adresses privees a ecarte des lignes)"
    # « rien d'anonyme n'a atteint l'origine » n'est vrai que si AUCUNE ligne n'a atteint les scénarios : sur
    # `surtout_liste_blanche`, des lignes hors liste blanche y sont parvenues, la phrase y serait fausse.
    case "$acq_verdict" in
      tout_en_liste_blanche|en_liste_blanche_sous_le_seuil)
        cs_cause_lb="$cs_cause_lb ; aucun trafic anonyme n'a atteint l'origine sur la fenêtre (filtré en amont, ou site injoignable)"
        cs_cause_a="$cs_cause_a ; aucun trafic anonyme n'a atteint l'origine sur la fenetre (filtre en amont, ou site injoignable)" ;;
    esac ;;
  *)
    cs_cause_lb="cause non établie : quelle liste blanche écarte les lignes n'a pas pu être lu"
    cs_cause_a="cause non etablie : quelle liste blanche ecarte les lignes n'a pas pu etre lu" ;;
esac
if [ "$acq_verdict" = tout_en_liste_blanche ]; then
  [ "$hsev" -lt 3 ] && hsev=3
  hmsg="$hmsg — ACQUISITION tout_en_liste_blanche : toutes les lignes analysées sont parties en liste blanche ($cs_rep_txt ; $cs_cause_lb), $cs_duree_m, l'absence d'alerte ne prouve rien"
elif [ "$acq_verdict" = en_liste_blanche_sous_le_seuil ]; then
  [ "$hsev" -lt 1 ] && hsev=1
  hmsg="$hmsg — acquisition en_liste_blanche_sous_le_seuil : toutes les lignes analysées sont parties en liste blanche ($cs_rep_txt ; $cs_cause_lb), $cs_duree_m ; refus de conclure au seuil"
elif [ "$acq_refus" -eq 1 ]; then
  [ "$hsev" -lt 3 ] && hsev=3
  hmsg="$hmsg — ACQUISITION $acq_verdict : aucune ligne n'atteint les scénarios, l'absence d'alerte ne prouve rien"
elif [ "$acq_verdict" = surtout_liste_blanche ]; then
  [ "$hsev" -lt 2 ] && hsev=2
  hmsg="$hmsg — ACQUISITION surtout_liste_blanche : $acq_part % des lignes analysées sont parties en liste blanche (seuil $CS_WL_SEUIL %, $cs_rep_txt ; $cs_cause_lb), la détection ne porte que sur le reste"
elif [ "$acq_part" -ge 0 ] 2>/dev/null; then
  hmsg="$hmsg — liste blanche : $acq_part % des lignes analysées"
fi
# P10.32-g — une source qui lit sans rien analyser parmi d'autres qui analysent (2 bis) : nommée, sévérité 1
# au moins, réserve dite, sans aveu. Le champ n'existe que lorsque la liste n'est pas vide.
hfields_lisent_sans_analyser=''
if [ "$acq_unparsed" != '[]' ]; then
  [ "$hsev" -lt 1 ] && hsev=1
  hmsg="$hmsg — acquisition : une source au moins lit sans rien analyser (parseur cassé ou format de journal changé), ses lignes n'atteignent pas les scénarios (acq_unparsed_sources)"
  hfields_lisent_sans_analyser="{\"acq_unparsed_sources\":$acq_unparsed}"
fi
# P10.32-g — combien de pods de la ressource lue existent, combien ont été lus (2 bis) : seulement quand
# l'acquisition est lue par `exec` dans une ressource kube (agent, ou LAPI en repli).
hfields_pods_de_l_agent=''
if [ -n "$cs_pods_ref" ]; then
  if [ "$cs_pods_liste" -gt 0 ]; then
    # Des sorties lues mais un calcul qui échoue : rien n'est retenu, aucun pod n'est dit lu, et les sorties lues
    # sont dites illisibles (elles ne sont ni « en échec » ni « non lues »).
    _ill=0; _ill_txt=''
    if [ "$acq_n" -lt 0 ] && [ "$cs_pods_lus" -gt 0 ]; then
      _ill=$cs_pods_lus; cs_pods_lus=0; _ill_txt=", $_ill lu(s) mais illisible(s)"
    fi
    if [ "$cs_pods_lus" -lt "$cs_pods" ]; then
      hmsg="$hmsg — acquisition : $cs_pods_lus pod(s) $cs_pods_de lu(s) sur $cs_pods ($cs_pods_ko en échec$_ill_txt, $((cs_pods - _ill - cs_pods_lus - cs_pods_ko)) non lu(s), au plus $CS_PODS_BORNE lus par passage) : les compteurs ne sont pas ceux du cluster"
    fi
  else
    cs_pods_lus=0; [ "$acq_n" -ge 0 ] && cs_pods_lus=1
    # Le pod lu par la ressource est en échec quand sa sortie n'a pas été retenue : commande en échec, coupée par le
    # délai, ou sortie qui n'est pas UN objet JSON — comme un pod de la liste.
    if [ "$acq_lu" -eq 0 ] || [ -z "$acq_in" ]; then cs_pods_ko=1; fi
    if [ "$cs_pods" -lt 0 ]; then
      hmsg="$hmsg — acquisition : $cs_pods_lus pod $cs_pods_de lu, nombre de pods $cs_pods_de non lu (liste des pods illisible : un seul lu, par la ressource) : les compteurs ne sont pas ceux du cluster"
    elif [ "$cs_pods" -gt "$cs_pods_lus" ]; then
      hmsg="$hmsg — acquisition : $cs_pods_lus pod $cs_pods_de lu sur $cs_pods (liste des pods illisible : un seul lu, par la ressource) : les compteurs ne sont pas ceux du cluster"
    fi
  fi
  # Un pod non lu ne fait jamais descendre la sévérité : une vue partielle est une réserve.
  if [ "$cs_pods" -lt 0 ] || [ "$cs_pods_lus" -lt "$cs_pods" ]; then
    if [ "$hsev" -lt 1 ]; then hsev=1; fi
  fi
  # Des pods coupés par le délai : combien, et ce que coûte au plus un passage.
  if [ "$cs_pods_coupes" -gt 0 ]; then
    hmsg="$hmsg — acquisition : $cs_pods_coupes pod(s) $cs_pods_de coupé(s) par le délai de $CS_DELAI_EXEC s par exécution (un passage lit au plus $CS_PODS_BORNE pods, $CS_DELAI_EXEC s chacun)"
  fi
  # `acq_agent_pods_failed` : pods en échec ce passage (commande en échec, coupée par le délai, sortie qui n'est pas un
  # objet JSON). Les sorties lues mais illisibles au calcul n'en sont pas (elles sont dites à part, plus haut).
  hfields_pods_de_l_agent="{\"acq_agent_pods\":$cs_pods,\"acq_agent_pods_read\":$cs_pods_lus,\"acq_agent_pods_failed\":$cs_pods_ko}"
fi
# P10.32-g — LA FORME DE L'ÉTAT ET L'ENSEMBLE DES PODS, DITS (2 bis). Un passage sans différence dit sa cause ; un pod
# disparu de la liste et un pod neuf sont nommés ; l'état tronqué dit combien de pods il retire.
if [ "$acq_n" -ge 0 ]; then
  case " $acq_sans_base " in *" ancienne_forme "*)
    hmsg="$hmsg — acquisition : état d'un pod unique à l'ancienne forme, non attribuable à l'un des $cs_pods_lus pods lus : aucune différence ce passage, l'état est posé par pod" ;;
  esac
  case " $acq_sans_base " in *" anonyme "*)
    hmsg="$hmsg — acquisition : état tenu par pod, lecture sans nom de pod : aucune différence ce passage, l'état est posé sous la source seule" ;;
  esac
  [ -z "$acq_jamais_lus" ] || hmsg="$hmsg — acquisition : pod(s) $cs_pods_de déjà listé(s) mais jamais lu(s) ($acq_jamais_lus) : aucune différence ce passage"
  [ -z "$acq_hors_etat" ] || hmsg="$hmsg — acquisition : pod(s) $cs_pods_de absent(s) d'un état tronqué ($acq_hors_etat) : aucune différence ce passage"
  [ "$acq_disparus_n" -eq 0 ] || hmsg="$hmsg — acquisition : $acq_disparus_n pod(s) $cs_pods_de disparu(s) de la liste ($acq_disparus) : leurs compteurs quittent les totaux, sans remise à zéro du moteur"
  [ "$acq_neufs_n" -eq 0 ] || hmsg="$hmsg — acquisition : $acq_neufs_n pod(s) $cs_pods_de neuf(s), lu(s) depuis zéro ($acq_neufs)"
  [ "$acq_retires" -eq 0 ] || hmsg="$hmsg — acquisition : état de $acq_retires pod(s) $cs_pods_de non lu(s) retiré (au plus $CS_ETAT_PODS_BORNE pods dans l'état)"
fi
# Les exécutions coupées par le délai hors des pods de la liste (ceux-là sont dits plus haut) ; l'outil absent.
_cs_delai_hors_pods=''
for _t in $_cs_delai; do [ "$_t" = acquisition/pods ] || _cs_delai_hors_pods="$_cs_delai_hors_pods $_t"; done
[ -z "$_cs_delai_hors_pods" ] || hmsg="$hmsg — exécution(s) coupée(s) par le délai de $CS_DELAI_EXEC s :$_cs_delai_hors_pods"
# Résolution de la LAPI coupée : ce passage sortait sur un aveu de sévérité 2 ; le battement qui part à sa place ne
# descend pas sous elle, même quand l'agent est lu (les alertes, elles, ne le sont pas).
if [ "$CS_LAPI_COUPEE" -eq 1 ] && [ "$hsev" -lt 2 ]; then hsev=2; fi
[ "$CS_BORNE_OUTIL" -eq 1 ] || hmsg="$hmsg — exécutions sans délai : l'outil timeout est absent ou inutilisable, une exécution qui ne rend pas retient le passage"
hfields="{\"scenarios_loaded\":$scen_loaded,\"scenarios_broken\":$scen_broken,\"agent_ready\":$ar,\"lapi_ok\":$lo,\"last_alert_age_s\":$last_age,\"acq_verdict\":\"$acq_verdict\",\"acq_sources\":$acq_n,\"acq_reads\":$acq_r,\"acq_parsed\":$acq_p,\"acq_unparsed\":$acq_u,\"acq_pour\":$acq_po,\"acq_whitelisted\":$acq_w,\"acq_reads_delta\":$acq_dr,\"acq_parsed_delta\":$acq_dp,\"acq_unparsed_delta\":$acq_du,\"acq_pour_delta\":$acq_dpo,\"acq_whitelisted_delta\":$acq_dw,\"acq_counters_reset\":$acq_reset,\"acq_frozen_sources\":$acq_frozen,\"acquisition\":$acq_detail}"
# Les morceaux facultatifs s'ajoutent EN FIN d'objet : absents, l'objet reste celui d'avant à l'octet.
[ -z "$hfields_lisent_sans_analyser" ] || hfields="${hfields%\}},${hfields_lisent_sans_analyser#\{}"
[ -z "$hfields_pods_de_l_agent" ] || hfields="${hfields%\}},${hfields_pods_de_l_agent#\{}"
# PAS de dedup (event.dedup est UNIQUE) -> chaque battement S'INSÈRE -> MAX(ts) avance -> heartbeat vivant.
events="$events${events:+,}$(heartbeat crowdsec "$hmsg" "$hfields" "$hsev")"

# S36 — L'AVEU PART PAR LE CANAL DEJA LIVRE, ET APRES le battement : le battement doit partir quoi
# qu'il arrive (son silence leve l'alerte MUET du capteur CONTINU), l'aveu s'y ajoute sans le
# remplacer. `plume_lecture_partielle` n'ecrit ni ne jette aucun marqueur — le seul de ce capteur,
# `crowdsec-acquisition.json` (P10.32-g), n'est mis en attente que sur une acquisition lue — elle
# nomme la lecture ratee, et `de-collector-unavailable` (severite 2) alerte dessus.
if [ -n "$_cs_ko" ]; then
  _cs_delai_a=''
  [ -z "$_cs_delai" ] || _cs_delai_a=" ; coupee(s) par le delai de $CS_DELAI_EXEC s :$_cs_delai"
  plume_lecture_partielle crowdsec source_illisible "lecture(s) CrowdSec en echec ce passage :$_cs_ko$_cs_delai_a (acces : LAPI par $CS_ACCES, agent par $CS_ACCES_AGENT). Les alertes et l'etat du moteur de cette portee ne sont PAS observes ; l'absence d'attaque ne peut PAS en etre conclue."
fi
# P10.32-g — aveu DISTINCT (cause propre, donc enveloppe propre) : ce que le moteur LIT n'est pas établi.
# LA CLÉ DE DÉDOUBLONNAGE NE PORTE PAS LES COMPTES. Le détail en porte (lignes lues, analysées) et,
# l'état n'avançant pas sur un refus, `aucune_analyse` voit ses lignes lues GRANDIR à chaque passage :
# une clé prise sur le détail changerait à chaque passage et la dédup horaire ne tiendrait plus (une
# alerte de couverture par passage). La matière de la clé est donc le verdict, la cause et, pour
# `tout_en_liste_blanche`, la variante de cause (`mandataire`, `vraies_adresses`, `repartition_inconnue`,
# P10.32-k) : une cause qui CHANGE dans l'heure est un fait neuf, un nouvel aveu ; ni la durée ni les
# comptes n'y entrent. Le central garde le détail du PREMIER aveu de l'heure, le battement porte les
# comptes du passage.
if [ "$acq_verdict" = tout_en_liste_blanche ]; then
  plume_lecture_partielle crowdsec "$acq_cause" "acquisition CrowdSec : tout_en_liste_blanche (sources : $acq_n, lignes analysees : $( [ "$acq_dp" -ge 0 ] && echo "$acq_dp" || echo "$acq_p"), en liste blanche : $( [ "$acq_dw" -ge 0 ] && echo "$acq_dw" || echo "$acq_w"), versees aux scenarios : 0 ; $cs_rep_a). Toutes les lignes analysees sont ecartees par une liste blanche ; $cs_cause_a. $cs_duree_a ; l'absence d'alerte ne peut PAS etre conclue." \
    "crowdsec acquisition $acq_verdict $acq_cause $cs_variante"
elif [ "$acq_refus" -eq 1 ]; then
  plume_lecture_partielle crowdsec "$acq_cause" "acquisition CrowdSec : $acq_verdict (sources : $acq_n, lignes lues depuis le passage precedent : $acq_dr, analysees : $acq_dp). Aucune ligne n'atteint les scenarios ; l'absence d'alerte ne peut PAS etre conclue." \
    "crowdsec acquisition $acq_verdict $acq_cause"
fi

# ── 3) SHIP : un seul spool par run (alertes éventuelles + battement de santé TOUJOURS présent).
[ -z "$events" ] && plume_exit_nodata
spool_write_then_ack "crowdsec-$ts.json" "$(emit_event "$events")"
