#!/usr/bin/env python3
"""Le capteur CrowdSec dit ce que le moteur LIT, et refuse de conclure quand il ne lit rien — garde de
CI (`P10.32-g`).

LE DÉFAUT QUE CETTE GARDE REND NON-ÉCRIVABLE
--------------------------------------------
`collectors/crowdsec.sh` émettait un battement de santé (scénarios chargés, scénarios cassés, agent
joignable, LAPI joignable) et RIEN sur ce que CrowdSec lisait. Une acquisition tombée à zéro ligne —
fichier de journal renommé à la recréation d'un pod, chemin faux, montage perdu — laissait la source
« fraîche » avec zéro alerte : indiscernable du calme, alors que `cscli metrics show acquisition
-o json` porte, par source, les compteurs `reads`, `parsed`, `unparsed`, `pour`, `whitelisted`.

CE QUE LA GARDE FAIT
--------------------
Elle JOUE le capteur LIVRÉ (`collectors/crowdsec.sh`, ou le chemin passé en argument — c'est ainsi
qu'une mutation s'éprouve), dans un bac : `PATH` réduit aux seuls outils dont le capteur a besoin (ni
`kubectl` ni `k3s` : un exécuteur d'intégration qui les porte ferait sinon chercher un agent kube),
`PLUME_CSCLI` pointé sur un FAUX `cscli` qui rend des sorties JSON fabriquées, spool et état dans un
répertoire temporaire. Les scénarios, chacun en un ou deux passages qui partagent l'état local :
  · sain             — premier passage `premier_passage` (différences -1, aucun refus), second passage
                       `lit` avec les compteurs et différences EXACTS par source et au total (valeurs
                       toutes distinctes : deux compteurs permutés rougissent), la source figée
                       nommée dans `acq_frozen_sources`, sévérité 0, aucun aveu d'acquisition ;
  · premier passage, une source à zéro — aucune ligne lue depuis le démarrage de l'agent alors que les
                       autres lisent : nommée dans `acq_frozen_sources` dès le premier passage, sans refus ;
  · figé             — même lecture, une source neuve encore vide : `aucune_lecture`, sévérité >= 3,
                       aveu de cause `source_absente`, état NON avancé (l'état avancé porterait la
                       source neuve : la comparaison est discriminante) ;
  · aucune source    — `{"acquisition":{}}` et `{}` sur un état déjà posé : `aucune_source`, sévérité
                       >= 3, aveu, état NON avancé (il vaudrait `{}`) ;
  · aucune analyse   — lignes lues, aucune analysée ni en liste blanche (au premier passage puis sur
                       l'intervalle) : `aucune_analyse`, cause `forme_inconnue`, état non avancé ;
  · état abîmé       — état précédent VIDE (0 octet), JSON de mauvaise forme ou non-JSON : traité en
                       premier passage, jamais en `illisible` (un refus n'écrit pas l'état, rien ne
                       le réparerait) ;
  · cent cinquante sources — `acq_sources` et les totaux couvrent les 150, le détail et
                       `acq_frozen_sources` sont bornés à 100 ; et quand SEULE la 150e lit (hors du
                       détail), les différences totales la comptent : `lit`, pas `aucune_lecture` ;
  · une source lit sans analyser parmi d'autres qui analysent — joué sous CHAQUE awk présent (gawk, mawk) :
                       le verdict des totaux est gardé (`lit`, `premier_passage`, `surtout_liste_blanche`), la
                       source est NOMMÉE dans `acq_unparsed_sources` (liste exacte, en fin d'objet), la sévérité
                       monte à 1 (2 reste 2), la réserve est dite, aucun aveu, l'état avance ; sur l'intervalle,
                       au premier passage (bord : UNE ligne lue), après une remise à zéro, sur la DIFFÉRENCE (une
                       source qui analysait avant), bornée à 100 ; une source toute en liste blanche ou qui a
                       analysé UNE ligne n'est pas nommée, ni une source figée. Sur les refus que la
                       garde joue par `attendre_refus` (`aucune_source`, `aucune_lecture`, `aucune_analyse`,
                       `illisible`, et `tout_en_liste_blanche` sans source qui lit sans analyser),
                       `acq_frozen_sources` reste vide et `acq_unparsed_sources` est absent. CE N'EST PAS VRAI DE
                       TOUT REFUS : `tout_en_liste_blanche` (seuil atteint ou réglé à 0) garde la liste des sources
                       qui lisent sans analyser, puisque d'autres lignes ont été analysées (la liste blanche les
                       compte) ; ce refus de sévérité 3 porte alors `acq_unparsed_sources`, et la garde ne le
                       réfute pas ;
  · toutes les sources analysent — battement (champs dans leur ordre, message, sévérité) IDENTIQUE à celui
                       du capteur d'avant ce changement, relevé sur lui, sous chaque awk ;
  · mode k3s, liste des pods illisible — faux `kubectl`, ni `PLUME_CSCLI` ni `cscli` local, pas de liste de
                       pods : compteurs lus par `exec` dans `ds/crowdsec-agent` (journal du faux kubectl),
                       `acq_agent_pods` et `acq_agent_pods_read` en fin d'objet : 3 pods (dit « 1 lu sur 3 », liste
                       illisible, sévérité 1), 1 pod (rien dit, sévérité 0), nombre illisible ou mal formé (-1, dit),
                       Deployment à 2 réplicas (`status.replicas`), lecture ratée (0 lu, dit même sur 1 pod), compteurs
                       LUS mais zéro source (`aucune_source`, 1 pod lu sur 1, rien dit des pods : le bord
                       `acq_sources = 0`) ; kubectl présent AVEC un cscli local : aucun champ de pods ;
  · mode k3s, chaque pod lu — liste des pods servie : trois pods dont un seul lit au second passage (compteurs
                       agrégés par source sur les trois, source qui lit dans un pod non figée, source muette dans le
                       seul pod qui la porte figée, UNE exécution `cscli metrics -o json` par pod et par passage, état
                       tenu par pod) ; source muette dans tous les pods (refus, comme avant) ; un pod en échec (les
                       autres lus et comptés, échec dit au message, sévérité 1, aveu `acquisition/pods`, et au passage
                       où il revient ses lignes d'avant ne comptent pas dans l'intervalle) ; tous en échec (`illisible`) ;
                       vingt pods (seize lus, seize exécutions, quatre dits non lus) ; statut qui annonce plus de pods
                       que la liste (le reste non lu) ; pod terminé (`Succeeded` et `Failed`) ni compté ni exécuté ;
                       au premier passage, le détail par source dit -1, jamais une somme de -1 ; UN pod lu par la liste :
                       battement identique à l'octet à celui du capteur d'avant (`K1_CHAMPS`, relevé en jouant ce
                       capteur-là dans ce banc), état sous sa clé d'avant. Puis : seul le DERNIER pod lit (différences
                       SOMMÉES sur les pods) ; un autre pod que le premier redémarre (`acq_counters_reset` vrai) ; un pod
                       lu par la liste dont tout part en liste blanche (répartition tirée de SA sortie, cause mandataire) ;
                       répartition sur trois pods (sommée par nœud, état `<pod> <nœud>`, entrées du pod en échec gardées,
                       celles d'un pod disparu oubliées, acquisition comprise) ; statut illisible et trois pods listés
                       (trois) ; sortie d'un pod en texte, en deux objets ou en tableau JSON (ce pod en échec, pas
                       l'acquisition) ; noms de pods rendus dans le désordre par l'API, autrement à chaque passage (les
                       seize mêmes lus, les premiers par nom, différence exacte) ; compteur
                       non numérique (aucun pod retenu, sorties « lues mais illisibles ») ; sélecteur à
                       `matchExpressions`, valeur d'étiquette ou nom de pod hors forme (liste illisible, un pod lu par la
                       ressource, aucun `exec pod/`) ; l'aveu nomme les chemins kube (LAPI et agent) ;
  · repli sur la LAPI — aucune ressource d'agent : les pods du Deployment de la LAPI lus un par un et dits sous les
                       mêmes champs (deux lus ; un en échec, dit) ; liste illisible : un pod lu par le Deployment, dit,
                       jamais « complet » ;
  · hôte k3s         — faux `k3s` seul (pas de `kubectl`) : repli sur la LAPI (chaque pod lu par `k3s kubectl`, dit,
                       un pod en échec avoué sous le chemin kube) et pods de l'agent (lus par `k3s`, échec avoué) ;
  · commande réglée  — premier mot de `PLUME_CSCLI` porteur d'un chemin (répertoire inventé du bac) : l'aveu ne dit que
                       le nom de fichier, assaini (`?` s'il porte un caractère hors nom), le répertoire n'est jamais
                       émis ; `cscli` natif : l'aveu dit « cscli local » ;
  · mode Docker      — `PLUME_CSCLI="docker exec crowdsec cscli"` contre un faux `docker` : battement identique à celui
                       d'un `cscli` local (compteurs du conteneur, aucun champ de pods) ; conteneur arrêté : refus
                       `illisible`, « INJOIGNABLE », sévérité 3, aveu qui nomme la commande (`commande PLUME_CSCLI
                       (docker)`) ;
  · liste blanche    — lignes lues, aucune analysée mais toutes en liste blanche : jamais
                       `aucune_analyse`, et depuis `P10.32-k` jamais `lit` non plus — c'est
                       `tout_en_liste_blanche`, un refus (cause `forme_inconnue`), sur deux passages ;
                       les échantillons « sains » portent une part en liste blanche SOUS le seuil
                       (les verdicts de liste blanche sont éprouvés par la garde de `P10.32-k`) ;
  · état impossible à poser — répertoire d'état sous un fichier : battement présent, aveu
                       `etat/acquisition` ;
  · clé stable       — `aucune_analyse` répété sur un état figé (lignes lues qui grandissent) : même
                       empreinte de clé de dédoublonnage d'un passage à l'autre ;
  · illisible        — `cscli metrics` en échec (cause `source_illisible`), une sortie qui n'est pas
                       du JSON, une sortie VIDE rendue avec le code 0, un compteur non numérique
                       (cause `forme_inconnue`), un faux `jq` qui rend VIDE (code 0) le seul morceau `.unparsed` ou
                       `.frozen` : `illisible`, compteurs -1, aveu, état non avancé, jamais un JSON cassé ;
  · redémarrage      — compteurs qui DIMINUENT et source neuve : `lit`, `acq_counters_reset` vrai,
                       différence = valeur courante, JAMAIS un négatif ;
  · rien depuis le démarrage — premier passage dont toutes les sources sont à zéro : `aucune_lecture`,
                       aucun état posé ;
  · cscli ancien     — `metrics show` absent, `metrics -o json` présent : le repli lit les compteurs.
  · liste blanche, prolongation de `P10.32-k` (mesuré en production le 2026-11-04) — RÉPARTITION par nœud de
                       liste blanche (`metrics show whitelists -o json`, forme des sources CrowdSec v1.6.8/v1.7.0)
                       nommée sur la fenêtre, contre un état séparé (`crowdsec-whitelists.json`) posé AVEC l'état
                       d'acquisition ; une liste de session qui écarte des lignes donne la cause « vraies adresses »,
                       jamais la cause mandataire, qui n'est dite que si tout part dans `crowdsecurity/whitelists` ;
                       répartition vide, en échec, `null`, non numérique ou mal formée : « répartition inconnue »,
                       aucune cause affirmée ; redémarrage (valeur courante) et nœud neuf (depuis zéro) ; un passage
                       qui avance sans répartition lisible écrit `null`, le suivant repart des totaux et le dit.
                       DURÉE : sous `PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES` (défaut 24),
                       `en_liste_blanche_sous_le_seuil`, sévérité 1, aucun aveu, durée et seuil dits, AUCUN des trois
                       états n'avance ; horodatage vieilli de 25 h : refus, aveu, durée dite, clé de dédoublonnage
                       identique à 25 h et à 30 h ; réglage 0 : refus immédiat ; réglage illisible : repli dit, défaut
                       appliqué ; horodatage absent ou futur : posé au passage qui le constate, dit tel ; horodatage
                       qui AVANCE sur tout passage qui lit (lit -> vieilli -> lit -> tout : sous le seuil, 0 h).
                       Les témoins du CHOIX de la cause : nom EXACT de la liste privée (une liste du hub à adresses
                       publiques n'est pas elle), nœud à différence nulle GARDÉ dans l'état, morceau mal formé posé
                       à côté d'un nœud valide (l'avaler laisserait une répartition partielle affirmer la cause
                       mandataire), dix plus GROS nœuds nommés et noms coupés à 80, état de listes blanches mal formé
                       rejeté, repli `metrics -o json` quand `show whitelists` n'a pas de section, variante de cause
                       dans la clé de dédoublonnage, compteur négatif mal formé, nom qui CONTIENT celui de la liste
                       privée sans l'être. La BASE de la répartition est jugée sur son libellé, dans les deux sens
                       (« sur la fenêtre » / « depuis le démarrage de l'agent »), au battement et à l'aveu ; « aucun
                       trafic anonyme n'a atteint l'origine » est exigé sous le seuil comme au refus. ÉTAT NON
                       INSCRIPTIBLE : l'horodatage ne pouvant se poser, refus sans attendre le seuil, dit, et
                       `etat/horodatage` avoué ; un faux `mktemp` ciblé fait échouer l'horodatage ou l'état des
                       listes blanches sur un passage qui lit : chacun avoué sous son nom.
  · délai d'exécution — une cale `timeout` dans le PATH du bac journalise la durée demandée (la constante du capteur, 10,
                       à chaque appel ; une ligne par appel kube, plus la sonde de l'outil : toute exécution kube est
                       bornée) et relaie au VRAI `timeout` sous un délai de banc de 4 s ; des faux qui ne rendent pas
                       (`sleep`). Un pod qui ne rend pas : coupé, compté en échec (`acq_agent_pods_failed`), dit coupé
                       avec le coût d'un passage, avoué, les autres lus, le battement part, passage court ; le pod lu
                       par la ressource qui ne rend pas : en échec, `illisible`, aucun repli retenté ; hors cluster,
                       l'acquisition, les alertes, le hub natif qui ne rendent pas : aveu nommé qui dit le délai, battement
                       présent, aucun repli retenté ; sans outil de délai : le battement d'avant plus une phrase qui le
                       dit (et pas de phrase avec l'outil). Le banc tue un passage qui ne rend pas (session propre) :
                       c'est une faute, pas une exception ;
  · forme de l'état  — d'un pod (état à l'ancienne forme) à trois : aucune différence, premier passage, cause dite, état
                       posé par pod, passage suivant exact ; de trois à un pod lu par la liste : la base du pod restant
                       (différence exacte), les deux autres dits disparus, état sous la source seule ; de trois à une
                       lecture par la ressource : aucune différence, cause dite ;
  · état des pods non lus — un pod lu passé au-delà de la borne garde son état et, revenu, ne compte que l'intervalle ; un
                       pod listé jamais lu est marqué et, entré dans la borne, ne compte pas son cumul (aucune différence,
                       dit) ; l'état est borné à 64 pods (le reste retiré et dit) et un pod retiré, lu plus tard, n'est
                       pas compté neuf ;
  · ensemble des pods — un pod recréé sous un autre nom : l'ancien dit disparu (état retiré), le neuf lu depuis zéro et
                       compté, totaux en baisse sans `acq_counters_reset` ; une liste devenue illisible (lecture par la
                       ressource) ne déclare aucun pod disparu ; un nom de pod hors forme vide la liste ENTIÈRE (aucun pod
                       dit disparu à tort, aucune entrée par pod laissée dans l'état à côté de la source seule) ; un
                       passage qui ne calcule aucune différence n'annonce aucun pod neuf ; le pod lu par la ressource dont
                       la sortie n'est pas un objet JSON compte en échec ; un pod UNIQUE recréé sous un autre nom est traité
                       comme au-delà d'un pod (la marque ` pod-unique <pod>` de l'état nomme le pod parti, le neuf est lu
                       depuis zéro et nommé, `acq_counters_reset` faux, sa répartition par liste blanche depuis zéro aussi) ;
                       le même pod dont les compteurs baissent reste une remise à zéro ; un état posé avant la marque garde la
                       règle d'avant (aucun nom inventé) et la reçoit, et un pod stable y garde son battement à l'octet ; une
                       lecture par la ressource ou hors cluster ne lit ni ne pose la marque, et ne la prend pas pour un état
                       par pod. Le champ `acq_agent_pods_failed` est jugé dans
                       chaque scénario qui juge les champs de pods (en fin d'objet, après `acq_agent_pods_read`) ;
  · coupures par mode — chaque exécution bornée en `cscli` natif, sur un hôte k3s (résolution de la LAPI et `cscli` par
                       `k3s kubectl`) et avec un agent en Deployment ; les alertes natives et k3s, le journal de l'agent,
                       `metrics show whitelists` et son repli qui ne rendent pas : coupés, dits au battement, avoués, le
                       repli des listes blanches non retenté après la coupure ; la coupure d'un pod dite une fois (sa
                       phrase propre, pas parmi les exécutions coupées) et avouée avec le délai ; sans outil de délai, un
                       code 124 rendu par la commande n'est jamais dit « coupé » ; la résolution de la LAPI coupée sur un
                       hôte qui porte `k3s` et `kubectl` : le second outil n'est pas essayé, le battement PART (sévérité 2
                       au moins, celle de l'aveu qui partait seul), les alertes sont en échec sans exécution et avouées,
                       la coupure dite (`resolution/lapi`) au battement et dans l'aveu, l'agent résolu lu (le plafond
                       d'exécutions de l'en-tête est jugé là où un passage en fait le plus : vingt pods listés,
                       `pods/au_dela_de_la_borne`) ; sans agent distinct, l'agent n'a aucune voie (dit) et la LAPI n'est
                       pas lue ; l'absence RÉELLE de toute voie (ni `cscli` ni outil kube, ou la LAPI absente sans
                       coupure) garde l'aveu `missing-dependency` et la sortie sans battement ; la
                       résolution de l'agent coupée : ni `get deploy`, ni lecture de l'agent dans la LAPI, coupure dite ;
                       le `get` de la ressource ou la liste coupés : dits, lecture par la ressource faite ;
  · listes blanches par pod — de trois pods à un : la répartition du pod restant prise contre sa base ; d'un à trois :
                       répartition dite depuis le démarrage ; un pod en échec pendant un passage sans différence garde
                       ses entrées ; un pod `Running` en échec est marqué, un pod `Pending` ne l'est pas et, lu au passage
                       suivant, est neuf (différences calculées).
Dans tous les cas : sortie 0, un battement `category=health` présent (son silence lèverait MUET), et
ses champs inclus dans l'en-tête `# plume-emits:` du capteur ; sur un refus, le message du battement
dit `ACQUISITION <verdict>`, et ne le dit pas sur un moteur qui lit. Le faux `cscli` n'exige pas
seulement le verbe : il ne rend l'échantillon qu'à `metrics show acquisition -o json` et à
`metrics -o json`, et répond aux autres sections et formats comme un vrai `cscli` (code 0, sans
acquisition).

L'INSTRUMENT SE VALIDE AVANT DE CONCLURE
----------------------------------------
Sans `sh` ou `jq`, ou si le capteur est introuvable, la garde REFUSE DE CONCLURE (code 2). Avant les
scénarios, elle vérifie que le faux `cscli` rend bien ce qui lui est demandé (épreuve du bac) : un
bouchon qui ne répond pas ferait passer tout capteur pour aveugle.

CE QU'ELLE NE TIENT PAS
-----------------------
· Les modes k3s et Docker ne sont joués que contre un faux `kubectl`, un faux `k3s` et un faux `docker` qui rendent la forme
  attendue ; aucun cluster, aucun conteneur réel. La forme `-o json` d'une ressource et d'une liste de pods est
  celle de l'API Kubernetes, réduite aux champs lus ; `cscli metrics -o json` est supposé porter l'acquisition et
  les listes blanches comme `metrics show` (sections du même nom), ce qu'aucun `cscli` réel ne prouve ici.
· Le délai est éprouvé sous une cale qui raccourcit la durée (4 s au lieu de 10) ; la cale vérifie que la durée
  demandée est la constante du capteur. Aucune machine lente réelle n'est jouée.
· « Sous chaque awk » : la sélection des sources qui lisent sans analyser passe par `jq`, pas par `awk` ; la
  boucle sur les awk ne mord donc que sur le reste du capteur. Le VPS d'exécution n'a que mawk.

MUTANTS DU CAPTEUR VUS ROUGES (chacun posé puis retiré) : champ `acq_unparsed_sources` toujours émis ; condition
« le total analysé n'est pas nul » retirée ; `.whitelisted == 0` retiré ; `reads > 0` changé en `reads > 1` ;
`parsed == 0` changé en `parsed <= 1` ; `.d` toujours (ou `.c` toujours) ; borne `[:100]` retirée ; sévérité
forcée à 1 (sans `-lt 1`) ; réserve retirée du message ; `CS_AGENT_PAR_KUBE` remplacé par `AGENT_REF` non vide ;
requête `status.replicas` pour un DaemonSet ; validation du nombre de pods retirée ; `-gt` changé en `-ge` ;
`acq_agent_pods_read` toujours 1 ; `acq_n -ge 0` changé en `-gt 0` (pod lu, zéro source) ; re-validation du
morceau `_un` retirée ; re-validation du morceau `_fz` retirée. Lecture par pod : un seul pod lu (borne à 1) ; pod
en échec ni compté ni avoué ; pod en échec qui interrompt la lecture des suivants ; repli qui se dit complet
(`acq_agent_pods_read` = `acq_agent_pods`) ; repli muet (pas de lecture des pods de la LAPI) ; Docker en échec rendu
calme (`hub list` en échec remplacé par `{}`) ; échec avoué sans le nom de la commande ; entrées d'état des pods en
échec perdues ; somme par source retirée ; plancher de sévérité retiré ; clé composée pour un pod unique ; pods
terminés comptés ; statut de la ressource ignoré. Puis : différence du premier pod seule (pas de somme) ; remise à
zéro du premier pod seule ; répartition par liste blanche lue hors de la sortie des pods ; clé d'état des listes
blanches sans le pod ; nœuds non regroupés ; entrées de listes blanches du pod en échec perdues ; entrées de tous les
pods gardées (acquisition, et listes blanches) ; sortie de pod non validée ; validation qui prend le premier de deux
objets ; nombre de pods sans le plus grand de la liste et du statut ; sorties illisibles dites lues ; message sans
« lues mais illisibles » ; `matchExpressions` ignoré ; validation du sélecteur retirée ; validation du nom de pod
retirée ; chemin kube de la LAPI et de l'agent non nommés dans l'aveu. Puis : outil kube du repli vidé sur un hôte
k3s ; filtre des pods `Succeeded` retiré ; garde de la somme des différences au premier passage retirée ; type objet de
la sortie d'un pod non vérifié ; assainissement du premier mot retiré ; réduction au nom de fichier retirée ; libellé
« cscli local » vidé ; tri des noms de pods retiré. Puis (délai, forme de l'état, ensemble des pods, échecs) : délai
retiré de l'exécution par pod ; coupure qui fait taire le battement (code de retour non capté sous `set -e`) ; un pod
vers plusieurs compté neuf ; plusieurs vers un compté neuf (base du pod restant non retrouvée) ; lecture sans nom de
pod comptée ; pod jamais lu compté neuf ; état d'un pod non lu jeté ; état d'un pod disparu gardé ; marque d'un pod
jamais lu absente ; marque d'état tronqué absente ; borne de l'état retirée ; pods disparus tus ; pods neufs tus ; champ
des échecs toujours 0 ; champ des échecs absent ; pod lu par la ressource en échec non compté ; repli retenté après une
coupure ; délai cru posé sans éprouver l'outil ; outil absent tu ; coupure des alertes tue ; coupures hors pods tues ;
pods coupés tus ; sortie non JSON du pod lu par la ressource non comptée en échec ; pods dits disparus sans liste
lisible ; liste partielle gardée après un nom de pod hors forme ; pods dits neufs sur un passage sans différence. Puis
(pod unique recréé, LAPI coupée) : marque du pod unique non lue ; marque non posée ; pod unique recréé lu comme une
remise à zéro ; remise à zéro jamais vue ; marque lue sur une lecture sans nom de pod ; marque posée sans nom de pod ;
répartition par liste blanche du pod recréé prise contre l'ancien ; pod parti non validé (chaîne vide, ou hors forme) ;
sortie rétablie après une résolution de la LAPI coupée ; second outil essayé après la coupure ; coupure de la LAPI non
dite ; plancher de sévérité retiré ; absence réelle de voie prise pour une coupure.
· La forme réelle de `cscli metrics` est celle de l'échantillon relevé (v1.8) ; une forme future
  différente rend `illisible`, ce qui est un refus, jamais un vert.
· Elle ne juge pas la règle du démon qui consommerait `acq_verdict` : aucune n'est livrée ; l'alerte
  vient de l'aveu par le canal `de-collector-unavailable`.

Sortie : 0 tenu · 1 au moins un verdict ou un champ faux · 2 l'instrument REFUSE DE CONCLURE.
"""
import glob
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import signal
import tempfile
import time

ICI = os.path.dirname(os.path.abspath(__file__))
RACINE = os.path.realpath(os.path.join(ICI, "..", ".."))
CAPTEUR = os.path.join(RACINE, "collectors", "crowdsec.sh")
LIB = os.path.join(RACINE, "collectors", "lib.sh")

OUTILS = ["sh", "jq", "date", "mktemp", "cat", "grep", "dirname", "basename", "cksum", "cut", "mv",
          "rm", "mkdir", "iconv", "head", "tail", "sed", "tr", "awk", "sync", "chmod", "printf", "env",
          "wc", "sort", "ls", "touch", "test", "[", "sleep"]

# Le faux `cscli` exige la commande EXACTE pour rendre l'échantillon. Le reste répond comme un vrai
# `cscli` répondrait, avec le code 0 : une autre section (`metrics show parsers -o json`) rend un
# objet SANS `acquisition`, un autre format (`-o human`, ou pas de `-o`) rend un tableau texte. Un
# capteur qui demanderait l'une ou l'autre ne serait ni sauvé par le repli ni servi par hasard : il
# lirait une réponse réelle qui ne porte pas l'acquisition, et rougirait.
FAUX_CSCLI = r"""#!/bin/sh
d="$FAKE_CS_DIR"
printf '%s\n' "$*" >> "$d/cscli.log"
# `lent_<appel>` : l'appel ne rend pas (un `sleep` long, que seul un délai coupe) ; `lent_repli` ne vise que
# `metrics -o json`. `rc124_alertes` : la commande des alertes rend d'elle-même le code 124, sans aucun délai posé.
lent() { [ -f "$d/lent_$1" ] && exec sleep 120; return 0; }
# `FAKE_CS_POD` : le pod dans lequel le faux kubectl a relayé l'exécution ; ses compteurs propres
# (`metrics_pod_<pod>`) remplacent alors l'échantillon commun.
m="$d/metrics"
[ -n "${FAKE_CS_POD:-}" ] && [ -f "$d/metrics_pod_$FAKE_CS_POD" ] && m="$d/metrics_pod_$FAKE_CS_POD"
case "$*" in
  "alerts list --limit 0 -o json") lent alertes; [ -f "$d/rc124_alertes" ] && exit 124; printf '[]' ;;
  "hub list -o json") lent hub; [ -f "$d/hub_ko" ] && exit 1; printf '{"scenarios":[{"name":"a"},{"name":"b"}]}' ;;
  "metrics show acquisition -o json") lent metrics; [ -f "$d/sans_show" ] && exit 1; [ -f "$d/metrics_ko" ] && exit 1; cat "$m" ;;
  "metrics show whitelists -o json") lent wl; [ -f "$d/wl_ko" ] && exit 1; if [ -f "$d/wl" ]; then cat "$d/wl"; else printf '{"whitelists":{}}'; fi ;;
  "metrics -o json") lent metrics; lent repli; [ -f "$d/metrics_ko" ] && exit 1; if [ -f "$d/metrics_tout" ]; then cat "$d/metrics_tout"; else cat "$m"; fi ;;
  "metrics show "*" -o json") printf '{"parsers":{}}' ;;
  metrics*) printf 'Acquisition Metrics:\n+--------+-------+\n| Source | Lines |\n+--------+-------+\n' ;;
  *) exit 1 ;;
esac
"""

# Faux `kubectl` du mode k3s : il ne répond qu'aux commandes EXACTES que le capteur doit poser, journalise chacune
# (`kubectl.log`), et relaie `exec … -- cscli …` au faux `cscli`. Le nombre de pods n'est rendu qu'à la requête
# jsonpath de la ressource résolue (`currentNumberScheduled` d'un DaemonSet, `replicas` d'un Deployment), ou dans le
# `status` de sa forme `-o json`, qui porte aussi le sélecteur `matchLabels` ; sans fichier `pods`, la requête jsonpath
# échoue et la forme JSON n'a pas de `status`. La liste des pods (`get pods -l <sélecteur exact> -o json`) n'existe que
# si le fichier `pods_liste` est posé (une ligne « nom phase » par pod) ; `exec pod/<nom>` relaie au faux `cscli` avec
# `FAKE_CS_POD=<nom>`, et échoue si `ko_pod_<nom>` est posé. `sans_agent` : ni DaemonSet ni Deployment d'agent (repli
# sur la LAPI, dont le Deployment répond aux mêmes requêtes, sous le sélecteur de la LAPI). Les requêtes jsonpath sont
# `match_expr` ajoute au sélecteur du DaemonSet un `matchExpressions` ; `sel_hostile` lui donne une valeur d'étiquette
# hors de la forme Kubernetes (une espace), et la liste est alors servie aussi sous ce sélecteur-là : un capteur qui
# l'accepterait lirait les pods. Les requêtes jsonpath sont
# celles du capteur d'avant la lecture par pod : elles restent servies pour que ce banc puisse jouer ce capteur-là, et
# que le battement d'un pod unique (`K1_CHAMPS`) se compare à lui.
FAUX_KUBECTL = r"""#!/bin/sh
d="$FAKE_CS_DIR"
printf '%s\n' "$*" >> "$d/kubectl.log"
# `lent_<appel>` : la résolution de la LAPI (`get_lapi`), du DaemonSet de l'agent (`get_ds`), le `get` de la ressource
# (`ressource`), la liste des pods (`liste`), le journal (`logs`) ne rendent pas. `sans_lapi` : le déploiement de la LAPI
# n'existe pas (la résolution échoue tout de suite, sans coupure).
lent() { [ -f "$d/lent_$1" ] && exec sleep 120; return 0; }
statut() {
  [ -f "$d/pods" ] || return 0
  v=$(cat "$d/pods"); case "$v" in ''|*[!0-9]*) v="\"$v\"" ;; esac
  printf ',"status":{"%s":%s}' "$1" "$v"
}
liste() {
  [ -f "$d/pods_liste" ] || exit 1
  printf '{"items":['; sep=''
  while read -r nom phase; do
    printf '%s{"metadata":{"name":"%s"},"status":{"phase":"%s"}}' "$sep" "$nom" "${phase:-Running}"; sep=','
  done < "$d/pods_liste"
  printf ']}'
}
case "$*" in
  "-n crowdsec get deploy crowdsec-lapi") lent get_lapi; [ -f "$d/sans_lapi" ] && exit 1; exit 0 ;;
  "-n crowdsec get ds crowdsec-agent") lent get_ds; [ -f "$d/sans_agent" ] && exit 1; [ -f "$d/agent_deploy" ] && exit 1; exit 0 ;;
  "-n crowdsec get deploy crowdsec-agent") [ -f "$d/sans_agent" ] && exit 1; [ -f "$d/agent_deploy" ] && exit 0; exit 1 ;;
  "-n crowdsec get ds/crowdsec-agent -o jsonpath={.status.currentNumberScheduled}")
    [ -f "$d/agent_deploy" ] && exit 1; [ -f "$d/pods" ] && { cat "$d/pods"; exit 0; }; exit 1 ;;
  "-n crowdsec get deploy/crowdsec-agent -o jsonpath={.status.replicas}")
    [ -f "$d/agent_deploy" ] && [ -f "$d/pods" ] && { cat "$d/pods"; exit 0; }; exit 1 ;;
  "-n crowdsec get deploy/crowdsec-lapi -o jsonpath={.status.replicas}")
    [ -f "$d/sans_agent" ] && [ -f "$d/pods" ] && { cat "$d/pods"; exit 0; }; exit 1 ;;
  "-n crowdsec get ds/crowdsec-agent -o json")
    lent ressource; [ -f "$d/agent_deploy" ] && exit 1
    if [ -f "$d/match_expr" ]; then
      printf '{"spec":{"selector":{"matchLabels":{"k8s-app":"crowdsec","type":"agent"},"matchExpressions":[{"key":"tier","operator":"In","values":["x"]}]}}%s}' "$(statut currentNumberScheduled)"
    elif [ -f "$d/sel_hostile" ]; then
      printf '{"spec":{"selector":{"matchLabels":{"k8s-app":"crowdsec","type":"agent x"}}}%s}' "$(statut currentNumberScheduled)"
    else
      printf '{"spec":{"selector":{"matchLabels":{"k8s-app":"crowdsec","type":"agent"}}}%s}' "$(statut currentNumberScheduled)"
    fi ;;
  "-n crowdsec get deploy/crowdsec-agent -o json")
    [ -f "$d/agent_deploy" ] || exit 1
    printf '{"spec":{"selector":{"matchLabels":{"k8s-app":"crowdsec","type":"agent"}}}%s}' "$(statut replicas)" ;;
  "-n crowdsec get deploy/crowdsec-lapi -o json")
    [ -f "$d/sans_agent" ] || exit 1
    printf '{"spec":{"selector":{"matchLabels":{"k8s-app":"crowdsec","type":"lapi"}}}%s}' "$(statut replicas)" ;;
  "-n crowdsec get pods -l k8s-app=crowdsec,type=agent -o json") lent liste; [ -f "$d/sans_agent" ] && exit 1; liste ;;
  "-n crowdsec get pods -l k8s-app=crowdsec,type=agent x -o json") liste ;;
  "-n crowdsec get pods -l k8s-app=crowdsec,type=lapi -o json") [ -f "$d/sans_agent" ] || exit 1; liste ;;
  "-n crowdsec logs "*) lent logs; exit 0 ;;
  "-n crowdsec exec pod/"*" -- cscli "*)
    p=${4#pod/}
    [ -f "$d/lent_pod_$p" ] && exec sleep 120
    [ -f "$d/ko_pod_$p" ] && { echo "error: unable to upgrade connection: container not found" >&2; exit 1; }
    while [ "$1" != "--" ]; do shift; done; shift; shift; FAKE_CS_POD=$p exec "$FAKE_CSCLI" "$@" ;;
  "-n crowdsec exec deploy/crowdsec-lapi -- cscli "*|"-n crowdsec exec ds/crowdsec-agent -c crowdsec-agent -- cscli "*|"-n crowdsec exec deploy/crowdsec-agent -c crowdsec-agent -- cscli "*)
    while [ "$1" != "--" ]; do shift; done; shift; shift; exec "$FAKE_CSCLI" "$@" ;;
  *) exit 1 ;;
esac
"""

# Faux `docker` du mode Docker : agent et LAPI dans UN conteneur, `cscli` atteint par `PLUME_CSCLI="docker exec
# crowdsec cscli"` (la commande configurable que le capteur admet). Il journalise chaque appel (`docker.log`), relaie
# `exec crowdsec cscli …` au faux `cscli`, et échoue comme un conteneur arrêté si `docker_ko` est posé.
FAUX_DOCKER = r"""#!/bin/sh
d="$FAKE_CS_DIR"
printf '%s\n' "$*" >> "$d/docker.log"
[ "$1" = exec ] && [ "$2" = crowdsec ] && [ "$3" = cscli ] || exit 125
[ -f "$d/docker_ko" ] && { echo "Error response from daemon: container is not running" >&2; exit 1; }
shift 3; exec "$FAKE_CSCLI" "$@"
"""

# Cale `timeout` du bac : chaque exécution bornée par le capteur passe par elle. Elle journalise la durée DEMANDÉE
# (`timeout.log`, une ligne par appel : la garde exige la constante du capteur à chaque ligne, et une ligne par appel
# kube), puis relaie au VRAI `timeout` sous un délai de banc court — c'est le vrai outil qui coupe, avec son code
# 124, mais un passage du banc ne dure pas dix secondes par appel qui ne rend pas.
FAUX_TIMEOUT = r"""#!/bin/sh
printf '%s\n' "$1" >> "$FAKE_CS_DIR/timeout.log"
shift
exec @VRAI@ @DELAI@ "$@"
"""
DELAI_BANC = 4
DELAI_CAPTEUR = "10"

# Faux `k3s` d'un hôte k3s : pas de `kubectl` dans le PATH, l'outil kube est `k3s kubectl`. Il journalise chaque appel
# (`k3s.log`) et relaie `k3s kubectl …` au faux `kubectl` (mêmes réponses, même journal `kubectl.log`).
FAUX_K3S = r"""#!/bin/sh
d="$FAKE_CS_DIR"
printf '%s\n' "$*" >> "$d/k3s.log"
[ "$1" = kubectl ] || exit 1
shift; exec "$FAKE_KUBECTL" "$@"
"""

# Premier mot de `PLUME_CSCLI` porteur d'un chemin : la commande vit sous un répertoire inventé du bac, sous un nom
# de fichier propre et sous un nom qui porte un caractère hors nom (`@`). Elle relaie comme le faux `docker`.
REP_COMMANDE = "opt-inventee/outils"
NOM_COMMANDE_PROPRE = "cscli-conteneur"
NOM_COMMANDE_HORS_NOM = "cs@cli"

S_A = "file:/var/log/containers/web-a.log"
S_OLD = "file:/var/log/containers/web-ancien.log"
S_NEW = "file:/var/log/containers/web-b.log"


def acq(d):
    return json.dumps({"acquisition": d})


# P10.32-k : les parts en liste blanche des échantillons sains restent SOUS le seuil par défaut du capteur
# (`surtout_liste_blanche`) — un échantillon où presque tout part en liste blanche n'est pas « sain ».
M1 = acq({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88},
          S_OLD: {"reads": 50, "parsed": 40, "unparsed": 10, "whitelisted": 4}})
M2 = acq({S_A: {"reads": 1300, "parsed": 1150, "unparsed": 150, "pour": 9, "whitelisted": 112},
          S_OLD: {"reads": 50, "parsed": 40, "unparsed": 10, "whitelisted": 4}})
M_RESTART = acq({S_NEW: {"reads": 30, "parsed": 25, "unparsed": 5, "pour": 1, "whitelisted": 20},
                 S_A: {"reads": 12, "parsed": 10, "unparsed": 2, "whitelisted": 9}})
M_ZERO = acq({S_A: {"reads": 0, "parsed": 0, "unparsed": 0, "whitelisted": 0}})
M1_NEUVE_VIDE = acq({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88},
                     S_OLD: {"reads": 50, "parsed": 40, "unparsed": 10, "whitelisted": 4},
                     S_NEW: {"reads": 0}})
# La borne `reads == 0` du premier passage : une source qui a lu UNE ligne depuis le démarrage de l'agent lit,
# elle n'est pas figée (un `<= 1` à sa place passait vert faute d'une telle source).
S_UNE = "file:/var/log/containers/web-une-ligne.log"
M1_NEUVE_VIDE_ET_UNE_LIGNE = acq({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88},
                                  S_UNE: {"reads": 1, "parsed": 1},
                                  S_NEW: {"reads": 0}})
M_NON_ANALYSE1 = acq({S_A: {"reads": 500, "unparsed": 500}})
M_NON_ANALYSE2 = acq({S_A: {"reads": 800, "unparsed": 800}})
M_A_ANALYSE = acq({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88}})
M_A_SANS_ANALYSE = acq({S_A: {"reads": 1200, "parsed": 900, "unparsed": 300, "pour": 7, "whitelisted": 88}})


M_WL1 = acq({S_A: {"reads": 100, "whitelisted": 100}})
M_WL2 = acq({S_A: {"reads": 200, "whitelisted": 200}})
M_DEUX_SOURCES1 = acq({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "whitelisted": 88},
                       S_NEW: {"reads": 60, "unparsed": 60}})
M_DEUX_SOURCES2 = acq({S_A: {"reads": 1100, "parsed": 990, "unparsed": 110, "whitelisted": 96},
                       S_NEW: {"reads": 90, "unparsed": 90}})
M_A_SANS_ANALYSE_BIS = acq({S_A: {"reads": 1500, "parsed": 900, "unparsed": 600, "pour": 7, "whitelisted": 88}})


def source_p(i):
    return f"file:/var/log/containers/p{i:03d}.log"


def beaucoup(n, lisent):
    """`n` sources ; celles dont l'indice est dans `lisent` ont lu 5 lignes (4 analysées) de plus."""
    return acq({source_p(i):
                {"reads": 10 + (5 if i in lisent else 0), "parsed": 7 + (4 if i in lisent else 0),
                 "unparsed": 3 + (1 if i in lisent else 0), "pour": 1, "whitelisted": 2}
                for i in range(n)})

fautes = []


def refus(msg):
    print(f"::error::check_crowdsec_sensor_says_what_it_reads : REFUSE DE CONCLURE — {msg}")
    sys.exit(2)


def faute(scen, msg):
    fautes.append(f"[{scen}] {msg}")


def champs_declares(capteur):
    with open(capteur, encoding="utf-8") as f:
        for ligne in f:
            m = re.match(r"#\s*plume-emits:\s*fields=(\S*)", ligne)
            if m:
                return set(x for x in m.group(1).split(",") if x)
    return None


class Bac:
    def __init__(self, capteur, awk=None):
        self.racine = tempfile.mkdtemp(prefix="plume-cs-acq-")
        self.bin = os.path.join(self.racine, "bin")
        os.mkdir(self.bin)
        # `bin_sans_delai` : les mêmes outils, sans `timeout` (l'hôte où l'outil de délai manque).
        self.bin_sans_delai = os.path.join(self.racine, "bin-sans-delai")
        os.mkdir(self.bin_sans_delai)
        for o in OUTILS:
            p = awk if (o == "awk" and awk) else shutil.which(o)
            if p:
                os.symlink(p, os.path.join(self.bin, o))
                os.symlink(p, os.path.join(self.bin_sans_delai, o))
        with open(os.path.join(self.bin, "timeout"), "w") as f:
            f.write(FAUX_TIMEOUT.replace("@VRAI@", shutil.which("timeout")).replace("@DELAI@", str(DELAI_BANC)))
        os.chmod(os.path.join(self.bin, "timeout"), stat.S_IRWXU)
        self.kube = os.path.join(self.racine, "kube")
        os.mkdir(self.kube)
        self.fake = os.path.join(self.racine, "fake-cscli")
        with open(self.fake, "w") as f:
            f.write(FAUX_CSCLI)
        os.chmod(self.fake, stat.S_IRWXU)
        with open(os.path.join(self.kube, "kubectl"), "w") as f:
            f.write(FAUX_KUBECTL)
        os.chmod(os.path.join(self.kube, "kubectl"), stat.S_IRWXU)
        self.docker = os.path.join(self.racine, "docker")
        os.mkdir(self.docker)
        with open(os.path.join(self.docker, "docker"), "w") as f:
            f.write(FAUX_DOCKER)
        os.chmod(os.path.join(self.docker, "docker"), stat.S_IRWXU)
        self.k3s = os.path.join(self.racine, "k3s")
        os.mkdir(self.k3s)
        with open(os.path.join(self.k3s, "k3s"), "w") as f:
            f.write(FAUX_K3S)
        os.chmod(os.path.join(self.k3s, "k3s"), stat.S_IRWXU)
        self.natif = os.path.join(self.racine, "natif")
        os.mkdir(self.natif)
        shutil.copy(self.fake, os.path.join(self.natif, "cscli"))
        self.commande = os.path.join(self.racine, REP_COMMANDE)
        os.makedirs(self.commande)
        for nom in (NOM_COMMANDE_PROPRE, NOM_COMMANDE_HORS_NOM):
            with open(os.path.join(self.commande, nom), "w") as f:
                f.write(FAUX_DOCKER)
            os.chmod(os.path.join(self.commande, nom), stat.S_IRWXU)
        self.capteur = capteur
        self.n = 0

    def nettoyer(self):
        shutil.rmtree(self.racine, ignore_errors=True)

    def scenario(self):
        self.n += 1
        d = os.path.join(self.racine, f"s{self.n}")
        os.makedirs(os.path.join(d, "etat"))
        os.makedirs(os.path.join(d, "cs"))
        return d

    def passage(self, d, metrics=None, ko=False, sans_show=False, etat=None, wl=None, wl_ko=False, env_sup=None,
                metrics_tout=None, kube=None, pods=None, agent_deploy=False, kube_et_cscli=False,
                pods_liste=None, metrics_pods=None, ko_pods=(), sans_agent=False, docker=False, docker_ko=False,
                match_expr=False, sel_hostile=False, k3s=False, natif=False, commande=None, hub_ko=False,
                lent=(), lent_pods=(), sans_delai=False, delai_banc=60, k3s_et_kubectl=False, rc124=(),
                sans_lapi=False, aucun_acces=False):
        cs = os.path.join(d, "cs")
        for nom in os.listdir(cs):
            if nom in ("metrics", "metrics_ko", "sans_show", "wl", "wl_ko", "metrics_tout", "pods", "agent_deploy",
                       "pods_liste", "sans_agent", "docker_ko", "match_expr", "sel_hostile", "hub_ko", "sans_lapi") or nom.startswith(("metrics_pod_", "ko_pod_", "lent_", "rc124_")):
                os.remove(os.path.join(cs, nom))
        for nom in lent:
            open(os.path.join(cs, "lent_" + nom), "w").close()
        for nom in lent_pods:
            open(os.path.join(cs, "lent_pod_" + nom), "w").close()
        for nom in rc124:
            open(os.path.join(cs, "rc124_" + nom), "w").close()
        if metrics is not None:
            with open(os.path.join(cs, "metrics"), "w") as f:
                f.write(metrics)
        if wl is not None:
            with open(os.path.join(cs, "wl"), "w") as f:
                f.write(wl)
        if metrics_tout is not None:
            with open(os.path.join(cs, "metrics_tout"), "w") as f:
                f.write(metrics_tout)
        if ko:
            open(os.path.join(cs, "metrics_ko"), "w").close()
        if wl_ko:
            open(os.path.join(cs, "wl_ko"), "w").close()
        if sans_show:
            open(os.path.join(cs, "sans_show"), "w").close()
        if pods is not None:
            with open(os.path.join(cs, "pods"), "w") as f:
                f.write(pods)
        if agent_deploy:
            open(os.path.join(cs, "agent_deploy"), "w").close()
        if pods_liste is not None:
            with open(os.path.join(cs, "pods_liste"), "w") as f:
                f.write("".join(x + "\n" for x in pods_liste))
        for nom, m in (metrics_pods or {}).items():
            with open(os.path.join(cs, "metrics_pod_" + nom), "w") as f:
                f.write(m)
        for nom in ko_pods:
            open(os.path.join(cs, "ko_pod_" + nom), "w").close()
        for drapeau, nom in ((sans_agent, "sans_agent"), (docker_ko, "docker_ko"), (match_expr, "match_expr"),
                             (sel_hostile, "sel_hostile"), (hub_ko, "hub_ko"), (sans_lapi, "sans_lapi")):
            if drapeau:
                open(os.path.join(cs, nom), "w").close()
        spool = tempfile.mkdtemp(dir=d, prefix="spool-")
        binp = self.bin_sans_delai if sans_delai else self.bin
        env = {"PATH": binp, "PLUME_CSCLI": self.fake, "FAKE_CS_DIR": cs,
               "PLUME_SPOOL": spool, "PLUME_STATE": etat or os.path.join(d, "etat"),
               "PLUME_LIB": LIB, "LC_ALL": "C.UTF-8", "HOME": d}
        # Mode k3s : un faux `kubectl` dans le PATH ; sans `PLUME_CSCLI` (et sans `cscli` dans le PATH), le
        # capteur passe par `exec` dans la ressource de l'agent. `kube_et_cscli` garde `PLUME_CSCLI` : un hôte qui
        # porte kubectl ET un cscli local lit l'agent localement, pas dans un pod.
        if kube or kube_et_cscli:
            env["PATH"] = self.kube + ":" + binp
            env["FAKE_CSCLI"] = self.fake
            if not kube_et_cscli:
                del env["PLUME_CSCLI"]
        # Mode Docker : un faux `docker` dans le PATH, `PLUME_CSCLI` pointé sur l'exécution dans le conteneur.
        if docker:
            env["PATH"] = self.docker + ":" + binp
            env["FAKE_CSCLI"] = self.fake
            env["PLUME_CSCLI"] = "docker exec crowdsec cscli"
        # Hôte k3s : un faux `k3s` seul dans le PATH (pas de `kubectl`), ni `PLUME_CSCLI` ni `cscli` local.
        if k3s:
            env["PATH"] = self.k3s + ":" + binp
            env["FAKE_CSCLI"] = self.fake
            env["FAKE_KUBECTL"] = os.path.join(self.kube, "kubectl")
            del env["PLUME_CSCLI"]
        # Hôte qui porte `k3s` ET `kubectl` : les deux outils kube, `k3s kubectl` d'abord.
        if k3s_et_kubectl:
            env["PATH"] = self.k3s + ":" + self.kube + ":" + binp
            env["FAKE_CSCLI"] = self.fake
            env["FAKE_KUBECTL"] = os.path.join(self.kube, "kubectl")
            env.pop("PLUME_CSCLI", None)
        # `cscli` natif : un faux `cscli` dans le PATH, sans `PLUME_CSCLI`.
        if natif:
            env["PATH"] = self.natif + ":" + binp
            del env["PLUME_CSCLI"]
        # Commande réglée dont le premier mot est un chemin : `<répertoire inventé>/<nom> exec crowdsec cscli`.
        if commande is not None:
            env["FAKE_CSCLI"] = self.fake
            env["PLUME_CSCLI"] = " " + os.path.join(self.commande, commande) + " exec crowdsec cscli"
        # Aucune voie : ni `PLUME_CSCLI`, ni `cscli` local, ni outil kube (le PATH du bac n'en porte aucun).
        if aucun_acces:
            env.pop("PLUME_CSCLI", None)
        env.update(env_sup or {})
        # Le capteur est joué dans sa propre session : un passage qui ne rend pas dans `delai_banc` secondes est tué
        # AVEC ses descendants (un faux qui dort ne survit pas au scénario), et c'est une faute, pas une exception.
        t0 = time.monotonic()
        p = subprocess.Popen([os.path.join(binp, "sh"), self.capteur], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            out, err = p.communicate(timeout=delai_banc)
            r = subprocess.CompletedProcess(p.args, p.returncode, out, err)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            out, err = p.communicate()
            r = subprocess.CompletedProcess(p.args, -9, out, f"passage tué par le banc après {delai_banc} s : le capteur ne rend pas")
        self.duree = time.monotonic() - t0
        evs = []
        for fp in sorted(glob.glob(os.path.join(spool, "*.json"))):
            with open(fp, encoding="utf-8") as f:
                txt = f.read()
            try:
                evs.extend(json.loads(txt).get("events", []))
            except ValueError:
                evs.append({"_illisible": os.path.basename(fp), "_texte": txt[:300]})
        return r, evs

    def etat(self, d, nom="crowdsec-acquisition.json"):
        p = os.path.join(d, "etat", nom)
        if not os.path.exists(p):
            return None
        with open(p) as f:
            return f.read()

    def poser(self, d, nom, texte):
        with open(os.path.join(d, "etat", nom), "w") as f:
            f.write(texte)


def battement(scen, r, evs, declares):
    if r.returncode != 0:
        faute(scen, f"le capteur sort en {r.returncode} : {r.stderr.strip()[:300]}")
        return None
    bad = [e for e in evs if "_illisible" in e]
    if bad:
        faute(scen, f"enveloppe de spool qui n'est pas du JSON : {bad[0]}")
    hb = [e for e in evs if e.get("source") == "crowdsec" and e.get("category") == "health"]
    if len(hb) != 1:
        faute(scen, f"{len(hb)} battement(s) de santé, attendu 1")
        return None
    f = hb[0].get("fields") or {}
    hors = set(f) - declares
    if hors:
        faute(scen, f"champ(s) émis absents de l'en-tête plume-emits : {sorted(hors)}")
    return hb[0]


def aveux_acquisition(evs):
    return [e for e in evs if e.get("category") == "config"
            and "acquisition CrowdSec" in ((e.get("fields") or {}).get("detail") or "")]


def attendre_refus(scen, hb, evs, verdict, cause):
    f = hb["fields"]
    if f.get("acq_verdict") != verdict:
        faute(scen, f"acq_verdict={f.get('acq_verdict')!r}, attendu {verdict!r}")
    if hb.get("severity", 0) < 3:
        faute(scen, f"sévérité du battement {hb.get('severity')} : un refus de conclure la relève à 3 au moins")
    if f"ACQUISITION {verdict} :" not in (hb.get("message") or ""):
        faute(scen, f"le message du battement ne dit pas le refus d'acquisition : {hb.get('message')!r}")
    # Sur les refus joués ici, aucune source n'est « figée parmi d'autres qui lisent » : la liste reste vide. Ni « lit sans
    # analyser parmi d'autres qui analysent » : le champ est absent.
    egal(scen, f, "acq_frozen_sources", [])
    if "acq_unparsed_sources" in f:
        faute(scen, f"acq_unparsed_sources présent sur un refus : {f.get('acq_unparsed_sources')!r}")
    av = aveux_acquisition(evs)
    if len(av) != 1:
        faute(scen, f"{len(av)} aveu(x) d'acquisition par le canal de couverture, attendu 1")
    else:
        fl = av[0]["fields"]
        if fl.get("collect_status") != "unavailable" or fl.get("reason") != "missing-source":
            faute(scen, f"aveu hors canal livré : {fl}")
        if f"({cause})" not in fl.get("detail", ""):
            faute(scen, f"cause attendue {cause!r} absente de l'aveu : {fl.get('detail')!r}")


def attendre_sans_refus(scen, hb, evs, verdict):
    f = hb["fields"]
    if f.get("acq_verdict") != verdict:
        faute(scen, f"acq_verdict={f.get('acq_verdict')!r}, attendu {verdict!r}")
    if hb.get("severity") != 0:
        faute(scen, f"sévérité {hb.get('severity')} sur un moteur sain qui lit, attendu 0")
    if aveux_acquisition(evs):
        faute(scen, "aveu d'acquisition émis alors que le moteur lit")
    if "ACQUISITION" in (hb.get("message") or ""):
        faute(scen, f"le message du battement annonce un refus d'acquisition sur un moteur qui lit : {hb.get('message')!r}")


def egal(scen, f, cle, attendu):
    if f.get(cle) != attendu:
        faute(scen, f"{cle}={f.get(cle)!r}, attendu {attendu!r}")


def detail_de(f, source):
    for x in f.get("acquisition") or []:
        if x.get("source") == source:
            return x
    return None


def lus_dans_etat(texte, source):
    """Compteur `reads` de `source` dans l'état local, None si l'état n'a pas la forme attendue."""
    try:
        e = json.loads(texte or "null")
    except ValueError:
        return None
    v = e.get(source) if isinstance(e, dict) else None
    return v.get("reads") if isinstance(v, dict) else None


# --- P10.32-k, prolongation (mesuré en production le 2026-11-04) -------------------------------------------
# Répartition par liste blanche (`cscli metrics show whitelists -o json`, forme lue dans les sources CrowdSec
# v1.6.8/v1.7.0 : nœud -> raison -> {hits, whitelisted}) et durée sans aucune ligne aux scénarios.
IMMEDIAT = {"PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES": "0"}
PRIVEE = "crowdsecurity/whitelists"
SSO = "exemple/session-sso"
WL_ETAT = "crowdsec-whitelists.json"
TS_ETAT = "crowdsec-scenarios-atteints.ts"
PHRASE_MANDATAIRE = "l'adresse cliente que CrowdSec lit est privée"
PHRASE_MANDATAIRE_A = "l'adresse cliente que CrowdSec lit est privee"
PHRASE_VRAIES = "le moteur lit les vraies adresses"
# Le LIBELLÉ de la répartition, pas un morceau qu'une autre phrase porterait (la cause « vraies adresses » finit par
# « sur la fenêtre ») : la base est jugée dans les deux sens.
REP_FENETRE = "répartition des lignes écartées sur la fenêtre :"
REP_DEMARRAGE = "répartition des lignes écartées depuis le démarrage de l'agent :"
REP_FENETRE_A = "repartition des lignes ecartees sur la fenetre :"
REP_DEMARRAGE_A = "repartition des lignes ecartees depuis le demarrage de l'agent :"
RIEN_D_ANONYME = "aucun trafic anonyme n'a atteint l'origine sur la fenêtre"
RIEN_D_ANONYME_A = "aucun trafic anonyme n'a atteint l'origine sur la fenetre"


def base(scen, msg, voulue):
    """La répartition dit SA base : `voulue` présente, l'autre absente."""
    oui, non = (REP_FENETRE, REP_DEMARRAGE) if voulue == "fenetre" else (REP_DEMARRAGE, REP_FENETRE)
    if oui not in msg or non in msg:
        faute(scen, f"base de la répartition : {oui!r} attendu, {non!r} interdit : {msg!r}")


def wl(d):
    return json.dumps({"whitelists": {nom: {"raison": {"hits": n + 3, "whitelisted": n}} for nom, n in d.items()}})


# Un passage où des lignes atteignent les scénarios (l'état avance), puis un passage tout en liste blanche :
# 100 lignes de plus, toutes écartées, aucune analysée hors liste blanche, aucune versée (forme disjointe).
M_LB_AVANT = acq({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88}})
M_LB_TOUT = acq({S_A: {"reads": 1100, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 188}})
M_LB_TOUT_BIS = acq({S_A: {"reads": 1150, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 238}})
M_LB_REDEMARRE = acq({S_A: {"reads": 50, "whitelisted": 50}})
# Après M_LB_AVANT : un passage qui LIT (100 analysées, 2 en liste blanche, 2 versées), puis 100 lignes toutes
# écartées.
M_LB_LIT = acq({S_A: {"reads": 1100, "parsed": 1000, "unparsed": 100, "pour": 9, "whitelisted": 90}})
M_LB_TOUT_APRES_LIT = acq({S_A: {"reads": 1200, "parsed": 1000, "unparsed": 100, "pour": 9, "whitelisted": 190}})


def aveux_reglage(evs, cle):
    return [e for e in evs if e.get("category") == "config"
            and (e.get("fields") or {}).get("collect_status") == "fallback"
            and cle in ((e.get("fields") or {}).get("detail") or "")]


def cle_aveu(evs):
    av = aveux_acquisition(evs)
    return av[0].get("dedup", "").rsplit("-", 1)[0] if len(av) == 1 else None


def sous_le_seuil(scen, hb, evs, *morceaux):
    """Sous le seuil de durée : verdict nommé, sévérité 1, AUCUN aveu, la durée et le seuil dits."""
    f = hb["fields"]
    egal(scen, f, "acq_verdict", "en_liste_blanche_sous_le_seuil")
    if hb.get("severity") != 1:
        faute(scen, f"sévérité {hb.get('severity')} sous le seuil de durée, attendu 1")
    if aveux_acquisition(evs):
        faute(scen, "aveu d'acquisition émis sous le seuil de durée")
    msg = hb.get("message") or ""
    for m in ("acquisition en_liste_blanche_sous_le_seuil :", "seuil 24 h") + morceaux:
        if m not in msg:
            faute(scen, f"{m!r} absent du message : {msg!r}")
    if "ACQUISITION" in msg:
        faute(scen, f"le message annonce un refus sous le seuil : {msg!r}")


def prolongation(bac, declares):
    maintenant = int(__import__("time").time())

    # P1 — répartition sur la fenêtre, une liste de session a écarté des lignes : la cause est « vraies adresses »,
    # jamais la cause mandataire ; sous le seuil (horodatage posé au passage qui avance) : sévérité 1, pas d'aveu,
    # aucun des trois états n'avance.
    s = "prolongation/vraies_adresses/sous_le_seuil"
    d = bac.scenario()
    r, evs = bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, SSO: 8}))
    if json.loads(bac.etat(d, WL_ETAT) or "null") != {PRIVEE: 80, SSO: 8}:
        faute(s, f"état des listes blanches non posé avec l'acquisition : {bac.etat(d, WL_ETAT)!r}")
    t0 = bac.etat(d, TS_ETAT)
    if not t0 or not t0.isdigit() or abs(int(t0) - maintenant) > 120:
        faute(s, f"horodatage non posé avec l'état d'acquisition : {t0!r}")
    avant = (bac.etat(d), bac.etat(d, WL_ETAT), bac.etat(d, TS_ETAT))
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 170, SSO: 18}))
    hb = battement(s, r, evs, declares)
    if hb:
        sous_le_seuil(s, hb, evs, f"{PRIVEE} : 90", f"{SSO} : 10", PHRASE_VRAIES, RIEN_D_ANONYME, "0 h 0")
        base(s, hb.get("message") or "", "fenetre")
        if PHRASE_MANDATAIRE in (hb.get("message") or ""):
            faute(s, "cause mandataire dite alors qu'une liste de session a écarté des lignes")
    if (bac.etat(d), bac.etat(d, WL_ETAT), bac.etat(d, TS_ETAT)) != avant:
        faute(s, "un état a avancé sous le seuil de durée : la fenêtre ne courrait plus")

    # P2 — au-delà du seuil (horodatage vieilli de 25 h) : refus, aveu, cause « vraies adresses », durée dite ;
    # la clé de dédoublonnage ne porte pas la durée (25 h puis 30 h : même clé) ; état non avancé.
    s = "prolongation/vraies_adresses/au_dela_du_seuil"
    bac.poser(d, TS_ETAT, str(maintenant - 25 * 3600))
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 170, SSO: 18}))
    hb = battement(s, r, evs, declares)
    cles = []
    if hb:
        attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
        base(s, hb.get("message") or "", "fenetre")
        for m in (f"{PRIVEE} : 90", f"{SSO} : 10", PHRASE_VRAIES, RIEN_D_ANONYME, "25 h", "seuil 24 h"):
            if m not in (hb.get("message") or ""):
                faute(s, f"{m!r} absent du message du refus : {hb.get('message')!r}")
        av = aveux_acquisition(evs)
        if len(av) == 1:
            det = av[0]["fields"].get("detail") or ""
            for m in (f"{PRIVEE} : 90", f"{SSO} : 10", PHRASE_VRAIES, RIEN_D_ANONYME_A, REP_FENETRE_A, "25 h"):
                if m not in det:
                    faute(s, f"{m!r} absent du détail de l'aveu : {det!r}")
            if PHRASE_MANDATAIRE_A in det:
                faute(s, f"cause mandataire dans l'aveu malgré une liste de session : {det!r}")
            if not det.isascii():
                faute(s, f"détail d'aveu hors ASCII : {det!r}")
        cles.append(cle_aveu(evs))
    bac.poser(d, TS_ETAT, str(maintenant - 30 * 3600))
    r, evs = bac.passage(d, M_LB_TOUT_BIS, wl=wl({PRIVEE: 210, SSO: 28}))
    cles.append(cle_aveu(evs))
    if None in cles or cles[0] != cles[1]:
        faute(s, f"clé de dédoublonnage qui suit la durée ou les comptes : {cles}")
    if (bac.etat(d), bac.etat(d, WL_ETAT)) != avant[:2]:
        faute(s, "état avancé sur un refus de liste blanche")

    # P3 — toutes les lignes écartées par la liste PRIVÉE : la cause mandataire, et seulement elle.
    for nom, env, refus_attendu in (("prolongation/mandataire/sous_le_seuil", None, False),
                                    ("prolongation/mandataire/reglage_zero", IMMEDIAT, True)):
        d = bac.scenario()
        bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, SSO: 8}), env_sup=env)
        r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 180, SSO: 8}), env_sup=env)
        hb = battement(nom, r, evs, declares)
        if hb:
            msg = hb.get("message") or ""
            if refus_attendu:
                attendre_refus(nom, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
                det = (aveux_acquisition(evs) or [{}])[0].get("fields", {}).get("detail", "")
                if PHRASE_MANDATAIRE_A not in det or f"{PRIVEE} : 100" not in det:
                    faute(nom, f"cause mandataire ou répartition absente de l'aveu : {det!r}")
            else:
                sous_le_seuil(nom, hb, evs, f"{PRIVEE} : 100")
            if PHRASE_MANDATAIRE not in msg or PHRASE_VRAIES in msg or SSO in msg:
                faute(nom, f"tout part dans la liste privée : cause mandataire attendue, seule : {msg!r}")

    # P4 — répartition illisible (section absente, en échec, compteur non numérique, nœud mal formé, raison mal
    # formée) : « répartition inconnue », ni cause mandataire ni « vraies adresses ». Le morceau mal formé est
    # posé À CÔTÉ d'un nœud valide (la liste privée) : une lecture qui l'avalerait (compteur ramené à 0, nœud ou
    # raison sautés) garderait le seul nœud privé et affirmerait la cause mandataire sur une répartition partielle.
    bon = {"r": {"hits": 183, "whitelisted": 180}}
    for nom, kw in (("prolongation/inconnue/vide", {"wl": json.dumps({"whitelists": {}})}),
                    ("prolongation/inconnue/echec", {"wl_ko": True}),
                    ("prolongation/inconnue/null", {"wl": json.dumps({"whitelists": None})}),
                    ("prolongation/inconnue/compteur",
                     {"wl": json.dumps({"whitelists": {PRIVEE: bon, SSO: {"r": {"whitelisted": "x"}}}})}),
                    # compteur NÉGATIF : il n'est pas « en dessous de l'état » (redémarrage), il est mal formé ; pris
                    # pour tel, sa différence négative serait écartée et le seul nœud privé affirmerait la cause.
                    ("prolongation/inconnue/negatif",
                     {"wl": json.dumps({"whitelists": {PRIVEE: bon, SSO: {"r": {"hits": 1, "whitelisted": -5}}}})}),
                    ("prolongation/inconnue/forme", {"wl": json.dumps({"whitelists": {PRIVEE: bon, SSO: 5}})}),
                    ("prolongation/inconnue/raison", {"wl": json.dumps({"whitelists": {PRIVEE: bon, SSO: {"r": 5}}})})):
        d = bac.scenario()
        bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, SSO: 8}))
        r, evs = bac.passage(d, M_LB_TOUT, env_sup=IMMEDIAT, **kw)
        hb = battement(nom, r, evs, declares)
        if hb:
            attendre_refus(nom, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
            msg = hb.get("message") or ""
            det = (aveux_acquisition(evs) or [{}])[0].get("fields", {}).get("detail", "")
            if "répartition inconnue" not in msg or "repartition inconnue" not in det:
                faute(nom, f"répartition illisible non dite : {msg!r}")
            if PHRASE_MANDATAIRE in msg or PHRASE_MANDATAIRE_A in det or PHRASE_VRAIES in msg:
                faute(nom, f"cause affirmée sur une répartition illisible : {msg!r}")

    # P5 — mêmes règles que l'acquisition : compteur qui baisse = redémarrage (valeur courante), nœud neuf à zéro.
    s = "prolongation/redemarrage_et_noeud_neuf"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, SSO: 8}))
    r, evs = bac.passage(d, M_LB_REDEMARRE, wl=wl({PRIVEE: 30, SSO: 20, "exemple/neuve": 5}), env_sup=IMMEDIAT)
    hb = battement(s, r, evs, declares)
    if hb:
        attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
        for m in (f"{PRIVEE} : 30", f"{SSO} : 12", "exemple/neuve : 5"):
            if m not in (hb.get("message") or ""):
                faute(s, f"{m!r} absent : {hb.get('message')!r}")

    # P6 — premier passage, aucun état ni horodatage : répartition depuis le démarrage de l'agent, horodatage
    # POSÉ à ce passage (et dit), sous le seuil ; l'état d'acquisition reste absent.
    s = "prolongation/horodatage_absent"
    d = bac.scenario()
    r, evs = bac.passage(d, M_WL1, wl=wl({PRIVEE: 100}))
    hb = battement(s, r, evs, declares)
    if hb:
        sous_le_seuil(s, hb, evs, "horodatage absent", f"{PRIVEE} : 100")
        base(s, hb.get("message") or "", "demarrage")
    t = bac.etat(d, TS_ETAT)
    if not t or not t.isdigit() or abs(int(t) - maintenant) > 120:
        faute(s, f"horodatage absent non posé au passage qui le constate : {t!r}")
    if bac.etat(d) is not None or bac.etat(d, WL_ETAT) is not None:
        faute(s, "état d'acquisition ou de listes blanches posé sous le seuil")
    # ... et un horodatage dans le futur (horloge revenue en arrière) est traité comme absent, re-posé.
    s = "prolongation/horodatage_futur"
    d = bac.scenario()
    bac.poser(d, TS_ETAT, str(maintenant + 10 * 3600))
    r, evs = bac.passage(d, M_WL1, wl=wl({PRIVEE: 100}))
    hb = battement(s, r, evs, declares)
    if hb:
        sous_le_seuil(s, hb, evs, "horodatage absent")
    t = bac.etat(d, TS_ETAT)
    if not t or not t.isdigit() or int(t) > maintenant + 120:
        faute(s, f"horodatage futur gardé : {t!r}")

    # P7 — réglage illisible : repli sur 24 dit (`fallback`), et le défaut s'applique (sous le seuil).
    s = "prolongation/reglage_illisible"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80}))
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 180}),
                         env_sup={"PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES": "un jour"})
    hb = battement(s, r, evs, declares)
    if hb:
        sous_le_seuil(s, hb, evs)
    if len(aveux_reglage(evs, "PLUME_CROWDSEC_SANS_SCENARIO_MAX_HEURES")) != 1:
        faute(s, "réglage de durée illisible non avoué (`fallback`)")

    # P8 — un passage qui avance avec une répartition illisible écrit `null` : le passage suivant repart des
    # totaux depuis le démarrage, il n'attribue pas à la fenêtre des lignes d'avant elle.
    s = "prolongation/avance_sans_repartition"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl_ko=True)
    if bac.etat(d) is None or (bac.etat(d, WL_ETAT) or "").strip() != "null":
        faute(s, f"état des listes blanches attendu `null` après une répartition illisible : {bac.etat(d, WL_ETAT)!r}")
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 180}))
    hb = battement(s, r, evs, declares)
    if hb:
        sous_le_seuil(s, hb, evs, f"{PRIVEE} : 180")
        base(s, hb.get("message") or "", "demarrage")

    # P9 — l'horodatage AVANCE à chaque passage qui avance, même s'il existe déjà : lit -> horodatage vieilli de
    # 25 h -> lit -> tout. La durée part du DERNIER passage qui a atteint les scénarios : sous le seuil, 0 h.
    # (Un horodatage posé seulement s'il manque ferait partir la durée de l'installation : 24 h après, chaque
    # `tout_en_liste_blanche` refuserait de nouveau à chaque passage.)
    s = "prolongation/horodatage_avance_sur_un_passage_qui_lit"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, SSO: 8}))
    bac.poser(d, TS_ETAT, str(maintenant - 25 * 3600))
    bac.passage(d, M_LB_LIT, wl=wl({PRIVEE: 82, SSO: 8}))
    t = bac.etat(d, TS_ETAT)
    if not t or not t.isdigit() or abs(int(t) - maintenant) > 120:
        faute(s, f"horodatage non avancé par un passage qui lit : {t!r} (maintenant {maintenant})")
    r, evs = bac.passage(d, M_LB_TOUT_APRES_LIT, wl=wl({PRIVEE: 182, SSO: 8}))
    hb = battement(s, r, evs, declares)
    if hb:
        sous_le_seuil(s, hb, evs, "0 h 0")

    # P10 — le NOM EXACT de la liste privée, pas un préfixe : une liste du hub `crowdsecurity/` qui porte des
    # adresses PUBLIQUES (`crowdsecurity/cdn-whitelist`) prouve que les vraies adresses sont lues.
    # ... ni un nom qui CONTIENT celui de la liste privée sans l'être (égalité, pas inclusion), ni un nom qui
    # COMMENCE ou FINIT par lui (`startswith` / `endswith` ne sont pas l'égalité non plus), ni un nom qui ne
    # diffère que par la CASSE (les noms de parseurs CrowdSec sont sensibles à la casse : `ascii_downcase` non plus).
    cle_vraies = None
    for s, cdn in (("prolongation/liste_du_hub_publique", "crowdsecurity/cdn-whitelist"),
                   ("prolongation/nom_qui_contient_la_liste_privee", "exemple/crowdsecurity/whitelists-publiques"),
                   ("prolongation/nom_qui_commence_par_la_liste_privee", "crowdsecurity/whitelists-publiques"),
                   ("prolongation/nom_qui_finit_par_la_liste_privee", "exemple/crowdsecurity/whitelists"),
                   ("prolongation/nom_qui_differe_de_la_liste_privee_par_la_casse", "CrowdSecurity/Whitelists")):
        d = bac.scenario()
        bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, cdn: 8}), env_sup=IMMEDIAT)
        r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 170, cdn: 18}), env_sup=IMMEDIAT)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
            msg = hb.get("message") or ""
            if f"{cdn} : 10" not in msg or PHRASE_VRAIES not in msg or PHRASE_MANDATAIRE in msg:
                faute(s, f"liste autre que la liste privée prise pour elle : {msg!r}")
            if cle_vraies is None:
                cle_vraies = cle_aveu(evs)

    # P11 — un nœud dont la différence est NULLE sur un passage qui avance reste dans l'état : au passage suivant,
    # il ne compte que ce qu'il a écarté sur la fenêtre (rien), il n'est pas recompté en entier.
    s = "prolongation/noeud_nul_garde_dans_l_etat"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, SSO: 8}), env_sup=IMMEDIAT)
    bac.passage(d, M_LB_LIT, wl=wl({PRIVEE: 82, SSO: 8}), env_sup=IMMEDIAT)
    if json.loads(bac.etat(d, WL_ETAT) or "null") != {PRIVEE: 82, SSO: 8}:
        faute(s, f"état des listes blanches qui perd un nœud à différence nulle : {bac.etat(d, WL_ETAT)!r}")
    r, evs = bac.passage(d, M_LB_TOUT_APRES_LIT, wl=wl({PRIVEE: 182, SSO: 8}), env_sup=IMMEDIAT)
    hb = battement(s, r, evs, declares)
    cle_mandataire = None
    if hb:
        attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
        msg = hb.get("message") or ""
        if f"{PRIVEE} : 100" not in msg or PHRASE_MANDATAIRE not in msg or SSO in msg or PHRASE_VRAIES in msg:
            faute(s, f"nœud sans ligne écartée sur la fenêtre recompté : {msg!r}")
        cle_mandataire = cle_aveu(evs)
    # ... et la variante de cause est dans la clé de dédoublonnage : une cause qui change dans l'heure est un
    # nouvel aveu (même verdict, même cause d'acquisition, variante différente).
    if cle_vraies is None or cle_mandataire is None or cle_vraies == cle_mandataire:
        faute(s, f"clé de dédoublonnage aveugle à la variante de cause : {cle_vraies!r} / {cle_mandataire!r}")

    # P11 bis — un compteur `whitelisted` à ZÉRO est un compteur valide (la borne est `>= 0`, pas `> 0`) : un nœud
    # qui n'a jamais rien écarté, à côté de la liste privée, ne rend pas la répartition inconnue.
    s = "prolongation/noeud_a_zero_reste_lisible"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, "exemple/zero": 0}), env_sup=IMMEDIAT)
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 180, "exemple/zero": 0}), env_sup=IMMEDIAT)
    hb = battement(s, r, evs, declares)
    if hb:
        attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
        msg = hb.get("message") or ""
        if f"{PRIVEE} : 100" not in msg or PHRASE_MANDATAIRE not in msg or "répartition inconnue" in msg:
            faute(s, f"compteur à zéro pris pour illisible : {msg!r}")

    # P12 — les dix nœuds nommés sont ceux qui écartent LE PLUS (pas les premiers par le nom), un nom long est
    # coupé à 80 caractères. Ici l'ordre des noms et celui des comptes sont INVERSES.
    s = "prolongation/repartition_ordre_et_troncature"
    long_nom = "exemple/" + "x" * 92 + "YZ"
    treize = {f"exemple/n{i:02d}": i + 1 for i in range(12)}
    treize[long_nom] = 50
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80}), env_sup=IMMEDIAT)
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl(dict(treize, **{PRIVEE: 80})), env_sup=IMMEDIAT)
    hb = battement(s, r, evs, declares)
    if hb:
        msg = hb.get("message") or ""
        for m in (long_nom[:80] + " : 50", "exemple/n11 : 12", "exemple/n03 : 4", "+3 autre(s)"):
            if m not in msg:
                faute(s, f"{m!r} absent de la répartition : {msg!r}")
        for m in (long_nom[:81], "exemple/n02 :", "exemple/n01 :", "exemple/n00 :"):
            if m in msg:
                faute(s, f"{m!r} présent : nœud hors des dix plus gros, ou nom non coupé à 80 : {msg!r}")

    # P13 — un état de listes blanches mal formé (compteur en texte) est rejeté : la répartition repart des
    # totaux depuis le démarrage de l'agent, et le dit ; elle ne se dit pas « sur la fenêtre ».
    s = "prolongation/etat_listes_blanches_mal_forme"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80}), env_sup=IMMEDIAT)
    bac.poser(d, WL_ETAT, json.dumps({PRIVEE: "80"}))
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 180}), env_sup=IMMEDIAT)
    hb = battement(s, r, evs, declares)
    if hb:
        msg = hb.get("message") or ""
        base(s, msg, "demarrage")
        if f"{PRIVEE} : 180" not in msg:
            faute(s, f"état de listes blanches mal formé pris pour une fenêtre : {msg!r}")
        det = (aveux_acquisition(evs) or [{}])[0].get("fields", {}).get("detail", "")
        if REP_DEMARRAGE_A not in det or REP_FENETRE_A in det:
            faute(s, f"base de la répartition fausse dans l'aveu : {det!r}")

    # P14 — `metrics show whitelists` qui réussit SANS section `whitelists` (version qui ne la porte pas) : le
    # repli `cscli metrics -o json` est lu, la répartition est nommée.
    s = "prolongation/show_sans_section_repli"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80, SSO: 8}), env_sup=IMMEDIAT)
    tout = json.dumps(dict(json.loads(M_LB_TOUT), **json.loads(wl({PRIVEE: 170, SSO: 18}))))
    r, evs = bac.passage(d, M_LB_TOUT, wl="{}", metrics_tout=tout, env_sup=IMMEDIAT)
    hb = battement(s, r, evs, declares)
    if hb:
        msg = hb.get("message") or ""
        if f"{PRIVEE} : 90" not in msg or f"{SSO} : 10" not in msg or "répartition inconnue" in msg:
            faute(s, f"repli non lu quand `show whitelists` n'a pas de section : {msg!r}")

    # P15 — ÉTAT NON INSCRIPTIBLE (même technique que `etat_non_inscriptible` : l'état sous un FICHIER). Tout part
    # en liste blanche, l'horodatage ne peut pas se poser : la durée ne court jamais. Sous le seuil, le refus ne
    # partirait JAMAIS ; le capteur refuse donc sans attendre (aussi sévère qu'avant le seuil), le dit, et avoue
    # l'écriture ratée (`etat/horodatage`). Réglage par défaut (24 h) : c'est lui qui tairait le refus.
    def aveu_etat(evs, morceau):
        return [e for e in evs if e.get("category") == "config"
                and morceau in ((e.get("fields") or {}).get("detail") or "")]

    s = "prolongation/horodatage_non_inscriptible"
    d = bac.scenario()
    bouchon = os.path.join(d, "bouchon")
    open(bouchon, "w").close()
    r, evs = bac.passage(d, M_WL1, wl=wl({PRIVEE: 100}), etat=os.path.join(bouchon, "etat"))
    hb = battement(s, r, evs, declares)
    if hb:
        attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
        if "horodatage non inscriptible" not in (hb.get("message") or ""):
            faute(s, f"durée qui ne peut pas courir non dite : {hb.get('message')!r}")
        det = (aveux_acquisition(evs) or [{}])[0].get("fields", {}).get("detail", "")
        if "horodatage non inscriptible" not in det:
            faute(s, f"durée qui ne peut pas courir non dite dans l'aveu : {det!r}")
        if len(aveu_etat(evs, "etat/horodatage")) != 1:
            faute(s, "horodatage non posé sans aveu `etat/horodatage`")

    # P16 — échecs d'écriture CIBLÉS par un faux `mktemp` placé devant le vrai dans le PATH du capteur : il échoue
    # pour UN gabarit d'état, délègue le reste. (a) sur un passage qui LIT, l'horodatage ou l'état des listes
    # blanches non posés sont avoués chacun sous son nom, l'état d'acquisition, lui, avance ; (b) sur un passage
    # tout en liste blanche dont l'état d'acquisition est lisible mais l'horodatage absent et non inscriptible :
    # refus sans attendre le seuil, comme en P15.
    faux = os.path.join(bac.racine, "faux-mktemp")
    if not os.path.isdir(faux):
        os.mkdir(faux)
        with open(os.path.join(faux, "mktemp"), "w") as f:
            f.write(f"#!{os.path.realpath(shutil.which('sh'))}\n"
                    f'case "$*" in *"$FAUX_MKTEMP_ECHEC"*) exit 1 ;; esac\n'
                    f'exec {os.path.join(bac.bin, "mktemp")} "$@"\n')
        os.chmod(os.path.join(faux, "mktemp"), stat.S_IRWXU)

    def env_echec(gabarit):
        return {"PATH": faux + ":" + bac.bin, "FAUX_MKTEMP_ECHEC": gabarit}

    for s, gabarit, morceau, autre, nom_etat in (
            ("prolongation/lit/horodatage_non_pose", ".crowdsec-scenarios.", "etat/horodatage",
             "etat/listes-blanches", TS_ETAT),
            ("prolongation/lit/listes_blanches_non_posees", ".crowdsec-whitelists.", "etat/listes-blanches",
             "etat/horodatage", WL_ETAT)):
        d = bac.scenario()
        r, evs = bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80}), env_sup=env_echec(gabarit))
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
        if len(aveu_etat(evs, morceau)) != 1 or aveu_etat(evs, autre):
            faute(s, f"écriture ratée de {morceau} non avouée, ou {autre} avoué à tort : "
                     f"{[(e.get('fields') or {}).get('detail') for e in evs if e.get('category') == 'config']}")
        if bac.etat(d) is None or bac.etat(d, nom_etat) is not None:
            faute(s, f"état d'acquisition non posé, ou {nom_etat} posé malgré l'échec")
    s = "prolongation/tout/horodatage_absent_non_inscriptible"
    d = bac.scenario()
    bac.passage(d, M_LB_AVANT, wl=wl({PRIVEE: 80}))
    os.remove(os.path.join(d, "etat", TS_ETAT))
    r, evs = bac.passage(d, M_LB_TOUT, wl=wl({PRIVEE: 180}), env_sup=env_echec(".crowdsec-scenarios."))
    hb = battement(s, r, evs, declares)
    if hb:
        attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
        if "horodatage non inscriptible" not in (hb.get("message") or ""):
            faute(s, f"durée qui ne peut pas courir non dite : {hb.get('message')!r}")
        if len(aveu_etat(evs, "etat/horodatage")) != 1:
            faute(s, "horodatage non posé sans aveu `etat/horodatage`")


# --- P10.32-g, restes : une source qui lit sans rien analyser parmi d'autres, et les pods de l'agent kube --------
AWK_EXERCES = ("gawk", "mawk")
PHRASE_NON_ANALYSEE = ("— acquisition : une source au moins lit sans rien analyser (parseur cassé ou format de journal "
                       "changé), ses lignes n'atteignent pas les scénarios (acq_unparsed_sources)")
S_B = "file:/var/log/containers/web-c.log"
S_UN_NON = "file:/var/log/containers/web-une-ligne-non-analysee.log"
A_M1 = {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88}
A_M2 = {"reads": 1300, "parsed": 1150, "unparsed": 150, "pour": 9, "whitelisted": 112}
# Premier passage : une source à 60 lignes lues et une à UNE seule ligne lue (le bord `reads > 0`), aucune analysée.
M_PREMIER_NON = acq({S_A: A_M1, S_NEW: {"reads": 60, "unparsed": 60}, S_UN_NON: {"reads": 1, "unparsed": 1}})
# Une source qui n'a reçu QUE des lignes en liste blanche a été analysée : jamais nommée.
M_LB_SEULE = acq({S_A: A_M1, S_B: {"reads": 40, "whitelisted": 40}})
# S_B analysait avant (50 analysées depuis le démarrage) et n'analyse plus rien sur l'intervalle : la base est la
# DIFFÉRENCE, pas le total.
M_B1 = acq({S_A: A_M1, S_B: {"reads": 100, "parsed": 50, "unparsed": 50}})
M_B2 = acq({S_A: A_M2, S_B: {"reads": 130, "parsed": 50, "unparsed": 80}})
# Part en liste blanche au seuil (95 %, forme incluse) ET une source non analysée : la sévérité 2 reste 2.
M_SURTOUT_NON = acq({S_A: {"reads": 100, "parsed": 100, "pour": 1, "whitelisted": 95}, S_NEW: {"reads": 50, "unparsed": 50}})

# D — le battement EXACT (champs dans leur ordre, message, sévérité) d'un hôte dont toutes les sources analysent,
# M1 puis M2, tel que le rendait le capteur d'avant ce changement (relevé sur lui) : il doit rester le même à l'octet.
SAIN2_MESSAGE = ("CrowdSec santé: 2 scénarios (chargement inconnu — log agent inaccessible) — liste blanche : 9 % des "
                 "lignes analysées")
SAIN2_CHAMPS = [
    ("scenarios_loaded", 2), ("scenarios_broken", -1), ("agent_ready", True), ("lapi_ok", True),
    ("last_alert_age_s", -1), ("acq_verdict", "lit"), ("acq_sources", 2), ("acq_reads", 1350), ("acq_parsed", 1190),
    ("acq_unparsed", 160), ("acq_pour", 9), ("acq_whitelisted", 116), ("acq_reads_delta", 300),
    ("acq_parsed_delta", 250), ("acq_unparsed_delta", 50), ("acq_pour_delta", 2), ("acq_whitelisted_delta", 24),
    ("acq_counters_reset", False), ("acq_frozen_sources", [S_OLD]),
    ("acquisition", [
        {"source": S_A, "reads": 1300, "parsed": 1150, "unparsed": 150, "pour": 9, "whitelisted": 112,
         "reads_delta": 300, "parsed_delta": 250, "unparsed_delta": 50, "pour_delta": 2, "whitelisted_delta": 24},
        {"source": S_OLD, "reads": 50, "parsed": 40, "unparsed": 10, "pour": 0, "whitelisted": 4,
         "reads_delta": 0, "parsed_delta": 0, "unparsed_delta": 0, "pour_delta": 0, "whitelisted_delta": 0}]),
]
# Liste des pods illisible (droit `list` absent, sélecteur à expressions) : un seul pod lu, par la ressource.
PODS_LUS_SUR = ("— acquisition : {lus} pod {nom} lu sur {n} (liste des pods illisible : un seul lu, par la ressource) : "
                "les compteurs ne sont pas ceux du cluster")
PODS_NON_LUS = ("— acquisition : {lus} pod {nom} lu, nombre de pods {nom} non lu (liste des pods illisible : un seul lu, "
                "par la ressource) : les compteurs ne sont pas ceux du cluster")
# Liste des pods lue : chaque pod est lu, dans la borne du capteur (16).
BORNE_PODS = 16
PLAFOND_D_EXECUTIONS = 26  # « au plus 26 exécutions bornées en mode kube », en-tête du capteur


def executions_bornees(d):
    """Les lignes que la cale de l'outil de délai a écrites pour ce scénario : une par exécution bornée."""
    p = os.path.join(d, "cs", "timeout.log")
    if not os.path.exists(p):
        return []
    with open(p) as fh:
        return fh.read().splitlines()
PODS_PARTIELS = ("— acquisition : {lus} pod(s) {nom} lu(s) sur {n} ({ko} en échec, {nl} non lu(s), au plus 16 lus par "
                 "passage) : les compteurs ne sont pas ceux du cluster")
# Sorties lues dont le calcul échoue : aucun pod retenu, les sorties dites « lues mais illisibles ».
PODS_ILLISIBLES = ("— acquisition : 0 pod(s) {nom} lu(s) sur {n} ({ko} en échec, {ill} lu(s) mais illisible(s), {nl} non "
                   "lu(s), au plus 16 lus par passage) : les compteurs ne sont pas ceux du cluster")
AGENT = "de l'agent"
LAPI = "de la LAPI"


def sans_config(scen, evs):
    cfg = [(e.get("fields") or {}).get("detail") for e in evs if e.get("category") == "config"]
    if cfg:
        faute(scen, f"aveu(x) émis alors qu'aucun n'est attendu : {cfg}")


def reserve_non_analysee(scen, hb, evs, verdict, nommees, severite):
    """Une source lit sans rien analyser parmi d'autres qui analysent : verdict des totaux gardé, sources nommées
    (liste exacte, dans l'ordre), sévérité, réserve dite, aucun aveu, aucune source figée nommée à tort."""
    f = hb["fields"]
    egal(scen, f, "acq_verdict", verdict)
    egal(scen, f, "acq_unparsed_sources", nommees)
    if hb.get("severity") != severite:
        faute(scen, f"sévérité {hb.get('severity')}, attendu {severite}")
    if PHRASE_NON_ANALYSEE not in (hb.get("message") or ""):
        faute(scen, f"réserve absente du message : {hb.get('message')!r}")
    if list(f)[-1] != "acq_unparsed_sources":
        faute(scen, f"acq_unparsed_sources n'est pas en fin d'objet : {list(f)}")
    sans_config(scen, evs)


def sans_reserve(scen, hb):
    f = hb["fields"]
    if "acq_unparsed_sources" in f:
        faute(scen, f"acq_unparsed_sources présent alors que chaque source qui lit analyse : {f['acq_unparsed_sources']!r}")
    if PHRASE_NON_ANALYSEE in (hb.get("message") or ""):
        faute(scen, f"réserve dite sans source non analysée : {hb.get('message')!r}")


def sources_non_analysees(capteur, nom_awk, awk, declares):
    bac = Bac(capteur, awk)
    t = lambda x: f"{nom_awk}/{x}"  # noqa: E731
    try:
        # D — toutes les sources analysent (une figée à côté) : battement identique à l'octet.
        s = t("toutes_analysent/octet")
        d = bac.scenario()
        bac.passage(d, M1)
        r, evs = bac.passage(d, M2)
        hb = battement(s, r, evs, declares)
        if hb:
            if list(hb["fields"].items()) != SAIN2_CHAMPS:
                faute(s, f"champs du battement changés : {list(hb['fields'].items())}")
            egal(s, hb, "message", SAIN2_MESSAGE)
            egal(s, hb, "severity", 0)
            sans_config(s, evs)

        # U1 — sur l'intervalle : S_NEW lit 30 lignes, n'en analyse aucune ; S_A analyse. `lit`, S_NEW nommée,
        # sévérité 1, et l'état AVANCE (comme pour une source figée : pas de refus).
        s = t("non_analysee/intervalle")
        d = bac.scenario()
        bac.passage(d, M_DEUX_SOURCES1)
        r, evs = bac.passage(d, M_DEUX_SOURCES2)
        hb = battement(s, r, evs, declares)
        if hb:
            reserve_non_analysee(s, hb, evs, "lit", [S_NEW], 1)
            egal(s, hb["fields"], "acq_frozen_sources", [])
            n = detail_de(hb["fields"], S_NEW) or {}
            if (n.get("reads_delta"), n.get("unparsed_delta"), n.get("parsed_delta")) != (30, 30, 0):
                faute(s, f"détail de la source non analysée faux : {n}")
        if lus_dans_etat(bac.etat(d), S_NEW) != 90:
            faute(s, f"état non avancé sur un passage qui lit avec une source non analysée : {bac.etat(d)!r}")

        # U2 — premier passage : base = depuis le démarrage ; la source à UNE ligne lue est nommée (bord `reads > 0`).
        s = t("non_analysee/premier_passage")
        d = bac.scenario()
        r, evs = bac.passage(d, M_PREMIER_NON)
        hb = battement(s, r, evs, declares)
        if hb:
            reserve_non_analysee(s, hb, evs, "premier_passage", [S_NEW, S_UN_NON], 1)
        if lus_dans_etat(bac.etat(d), S_NEW) != 60:
            faute(s, f"état non posé au premier passage : {bac.etat(d)!r}")

        # U3 — remise à zéro des compteurs : la différence d'une source qui redémarre vaut sa valeur courante.
        s = t("non_analysee/remise_a_zero")
        d = bac.scenario()
        bac.passage(d, M_DEUX_SOURCES2)
        r, evs = bac.passage(d, M_DEUX_SOURCES1)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_counters_reset", True)
            reserve_non_analysee(s, hb, evs, "lit", [S_NEW], 1)

        # U4 — une source dont toutes les lignes sont parties en liste blanche a été analysée : pas nommée.
        s = t("liste_blanche_seule/pas_nommee")
        d = bac.scenario()
        r, evs = bac.passage(d, M_LB_SEULE)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            sans_reserve(s, hb)

        # U5 — une source qui a analysé UNE ligne n'est pas nommée (bord `parsed == 0`) ; la source qui ne lit rien
        # est figée, pas « non analysée ».
        s = t("une_ligne_analysee/pas_nommee")
        d = bac.scenario()
        r, evs = bac.passage(d, M1_NEUVE_VIDE_ET_UNE_LIGNE)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            egal(s, hb["fields"], "acq_frozen_sources", [S_NEW])
            sans_reserve(s, hb)

        # U6 — avec un état : la base est la DIFFÉRENCE. S_B a 50 lignes analysées depuis le démarrage, aucune sur
        # l'intervalle : nommée.
        s = t("non_analysee/sur_la_difference")
        d = bac.scenario()
        bac.passage(d, M_B1)
        r, evs = bac.passage(d, M_B2)
        hb = battement(s, r, evs, declares)
        if hb:
            reserve_non_analysee(s, hb, evs, "lit", [S_B], 1)

        # U7 — cent cinquante sources non analysées à côté d'une qui analyse : la liste est bornée à 100.
        s = t("non_analysee/borne")
        d = bac.scenario()
        cent50 = {S_A: A_M1}
        cent50.update({source_p(i): {"reads": 10, "unparsed": 10} for i in range(150)})
        r, evs = bac.passage(d, acq(cent50))
        hb = battement(s, r, evs, declares)
        if hb:
            reserve_non_analysee(s, hb, evs, "premier_passage", [source_p(i) for i in range(100)], 1)

        # U8 — part en liste blanche au seuil ET source non analysée : la sévérité 2 de `surtout_liste_blanche` reste
        # 2 (la réserve ne l'abaisse pas), les deux phrases sont dites.
        s = t("non_analysee/surtout_liste_blanche")
        d = bac.scenario()
        r, evs = bac.passage(d, M_SURTOUT_NON)
        hb = battement(s, r, evs, declares)
        if hb:
            reserve_non_analysee(s, hb, evs, "surtout_liste_blanche", [S_NEW], 2)
            if "ACQUISITION surtout_liste_blanche :" not in (hb.get("message") or ""):
                faute(s, f"verdict de liste blanche non dit : {hb.get('message')!r}")

        # K — mode k3s (faux kubectl, ni PLUME_CSCLI ni cscli local) : l'agent est lu par `exec` dans le DaemonSet.
        def pods(s, hb, n, lus, phrase, ko=0):
            f = hb["fields"]
            if list(f)[-3:] != ["acq_agent_pods", "acq_agent_pods_read", "acq_agent_pods_failed"]:
                faute(s, f"champs de pods absents ou hors fin d'objet : {list(f)[-4:]}")
            egal(s, f, "acq_agent_pods", n)
            egal(s, f, "acq_agent_pods_read", lus)
            egal(s, f, "acq_agent_pods_failed", ko)
            msg = hb.get("message") or ""
            if phrase is None:
                if "pod de l'agent" in msg:
                    faute(s, f"le message parle des pods alors que tous sont lus : {msg!r}")
            elif phrase not in msg:
                faute(s, f"{phrase!r} absent du message : {msg!r}")

        # Liste des pods ILLISIBLE (aucun fichier `pods_liste`) : un seul pod est lu, par la ressource, comme avant la
        # lecture de chaque pod ; c'est dit, et la sévérité monte à 1 dès que des pods existent sans être lus.
        for nom, kw, n, lus, phrase in (
                ("ds/trois_pods", {"pods": "3"}, 3, 1, PODS_LUS_SUR.format(lus=1, n=3, nom=AGENT)),
                ("ds/un_pod", {"pods": "1"}, 1, 1, None),
                ("ds/nombre_illisible", {}, -1, 1, PODS_NON_LUS.format(lus=1, nom=AGENT)),
                ("ds/nombre_mal_forme", {"pods": "2x"}, -1, 1, PODS_NON_LUS.format(lus=1, nom=AGENT)),
                ("deploy/deux_replicas", {"pods": "2", "agent_deploy": True}, 2, 1,
                 PODS_LUS_SUR.format(lus=1, n=2, nom=AGENT))):
            s = t("k3s/liste_illisible/" + nom)
            d = bac.scenario()
            r, evs = bac.passage(d, M1, kube=True, **kw)
            hb = battement(s, r, evs, declares)
            if hb:
                egal(s, hb["fields"], "acq_verdict", "premier_passage")
                if aveux_acquisition(evs):
                    faute(s, "aveu d'acquisition émis alors que le moteur lit")
                # La réserve sur les pods s'écrit « acquisition : » en minuscules ; « ACQUISITION » est le mot d'un
                # refus, et le moteur lit.
                if "ACQUISITION" in (hb.get("message") or ""):
                    faute(s, f"le message du battement annonce un refus d'acquisition sur un moteur qui lit : {hb.get('message')!r}")
                egal(s, hb, "severity", 0 if phrase is None else 1)
                egal(s, hb["fields"], "acq_reads", 1050)
                pods(s, hb, n, lus, phrase)
            ref = "deploy/crowdsec-agent" if kw.get("agent_deploy") else "ds/crowdsec-agent"
            with open(os.path.join(d, "cs", "kubectl.log")) as fh:
                journal = fh.read()
            if f"-n crowdsec exec {ref} -c crowdsec-agent -- cscli metrics show acquisition -o json" not in journal:
                faute(s, f"compteurs non lus par exec dans {ref} : {journal!r}")
        # Compteurs non lus (cscli metrics en échec) : 0 pod lu, dit même quand la ressource n'en a qu'un.
        for nom, nb in (("ds/trois_pods_lecture_ratee", "3"), ("ds/un_pod_lecture_ratee", "1")):
            s = t("k3s/liste_illisible/" + nom)
            d = bac.scenario()
            r, evs = bac.passage(d, M1, ko=True, kube=True, pods=nb)
            hb = battement(s, r, evs, declares)
            if hb:
                attendre_refus(s, hb, evs, "illisible", "source_illisible")
                pods(s, hb, int(nb), 0, PODS_LUS_SUR.format(lus=0, n=int(nb), nom=AGENT), ko=1)
        # Compteurs LUS mais zéro source d'acquisition (`{"acquisition":{}}`) : le pod a bien été lu (1 lu), le refus
        # `aucune_source` vient de ce qu'il dit, pas d'une lecture ratée — « 0 pod lu » serait faux.
        s = t("k3s/ds/un_pod_zero_source")
        d = bac.scenario()
        r, evs = bac.passage(d, acq({}), kube=True, pods="1")
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "aucune_source", "source_absente")
            egal(s, hb["fields"], "acq_sources", 0)
            pods(s, hb, 1, 1, None)
        # kubectl présent ET cscli local (PLUME_CSCLI) : l'agent est lu localement, aucun champ de pods.
        s = t("kubectl_et_cscli_local/sans_pods")
        d = bac.scenario()
        r, evs = bac.passage(d, M1, kube_et_cscli=True, pods="3")
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            if {"acq_agent_pods", "acq_agent_pods_read", "acq_agent_pods_failed"} & set(hb["fields"]) or "pod de l'agent" in (hb.get("message") or ""):
                faute(s, f"pods dits alors que l'agent est lu par le cscli local : {hb['fields']} {hb.get('message')!r}")
    finally:
        bac.nettoyer()
    return bac.n


# --- P10.32-g, restes : chaque pod de l'agent lu, le repli sur la LAPI qui dit ce qu'il lit, Docker joué -------------
def pods_agent(**kw):
    return {nom: acq(srcs) for nom, srcs in kw.items()}


C_A1 = {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88}
C_A2 = {"reads": 1300, "parsed": 1150, "unparsed": 150, "pour": 9, "whitelisted": 112}
C_A3 = {"reads": 1400, "parsed": 1240, "unparsed": 160, "pour": 9, "whitelisted": 120}
C_B = {"reads": 400, "parsed": 350, "unparsed": 50, "pour": 2, "whitelisted": 30}
C_B_SEULE = {"reads": 20, "parsed": 18, "unparsed": 2}
C_C = {"reads": 300, "parsed": 280, "unparsed": 20, "pour": 1, "whitelisted": 20}
TROIS = ["agent-a", "agent-b", "agent-c"]
# Trois pods : S_A existe sur chacun, S_B sur le seul agent-b. Au second passage, SEUL agent-a lit (S_A, +300).
P3_1 = {"agent-a": acq({S_A: C_A1}), "agent-b": acq({S_A: C_B, S_B: C_B_SEULE}), "agent-c": acq({S_A: C_C})}
P3_2 = dict(P3_1, **{"agent-a": acq({S_A: C_A2})})
P3_3 = dict(P3_1, **{"agent-a": acq({S_A: C_A3})})
# Le battement d'UN pod lu par la liste, M1 puis M2, tel que le rend le capteur d'avant (un seul pod lu par la
# ressource, relevé sur lui) : il doit rester le même à l'octet.
K1_CHAMPS = ([("scenarios_broken", 0) if k == "scenarios_broken" else (k, v) for k, v in SAIN2_CHAMPS]
             + [("acq_agent_pods", 1), ("acq_agent_pods_read", 1), ("acq_agent_pods_failed", 0)])
K1_MESSAGE = "CrowdSec santé: 2 scénarios, 0 erreur de chargement — liste blanche : 9 % des lignes analysées"


# Le chemin pris, nommé dans l'aveu d'une lecture en échec (LAPI et agent, en kube par `kubectl`).
ACCES_KUBE = "(acces : LAPI par exec kube dans deploy/crowdsec-lapi, agent par exec kube dans ds/crowdsec-agent)"


def avec_wl(srcs, noeuds):
    """Sortie de `cscli metrics -o json` d'un pod : l'acquisition ET la répartition par liste blanche."""
    return json.dumps({"acquisition": srcs, "whitelists": json.loads(wl(noeuds))["whitelists"]})


def etat_json(bac, d, nom="crowdsec-acquisition.json"):
    try:
        return json.loads(bac.etat(d, nom) or "null")
    except ValueError:
        return None


def execs_par_pod(d):
    """Exécutions `exec pod/<nom>` du journal du faux kubectl, par pod."""
    with open(os.path.join(d, "cs", "kubectl.log")) as fh:
        lignes = fh.read().splitlines()
    n = {}
    for x in lignes:
        m = re.match(r"-n crowdsec exec pod/(\S+) ", x)
        if m:
            n.setdefault(m.group(1), []).append(x)
    return n


def aveux_pods(evs):
    return [e for e in evs if e.get("category") == "config"
            and "acquisition/pods" in ((e.get("fields") or {}).get("detail") or "")]


def champs_pods(s, hb, n, lus, phrase, severite, ko=0):
    f = hb["fields"]
    if list(f)[-3:] != ["acq_agent_pods", "acq_agent_pods_read", "acq_agent_pods_failed"]:
        faute(s, f"champs de pods absents ou hors fin d'objet : {list(f)[-4:]}")
    egal(s, f, "acq_agent_pods", n)
    egal(s, f, "acq_agent_pods_read", lus)
    egal(s, f, "acq_agent_pods_failed", ko)
    msg = hb.get("message") or ""
    if phrase is None:
        if "pod" in msg:
            faute(s, f"le message parle des pods alors que tous sont lus : {msg!r}")
    elif phrase not in msg:
        faute(s, f"{phrase!r} absent du message : {msg!r}")
    egal(s, hb, "severity", severite)


def pods_et_docker(capteur, declares):
    bac = Bac(capteur)
    try:
        # B1 — trois pods de l'agent, tous lus ; au second passage SEUL agent-a lit. Les compteurs sont ceux des
        # trois pods, agrégés par source ; S_A, qui lit dans un pod et rien dans les deux autres, n'est pas figée ;
        # S_B, muette dans le seul pod qui la porte, l'est. Une exécution par pod et par passage.
        s = "pods/trois_un_seul_lit"
        d = bac.scenario()
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        hb = battement(s + "/1", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/1", hb, evs, "premier_passage")
            f = hb["fields"]
            for k, v in (("acq_sources", 2), ("acq_reads", 1720), ("acq_parsed", 1548), ("acq_unparsed", 172),
                         ("acq_pour", 10), ("acq_whitelisted", 138)):
                egal(s + "/1", f, k, v)
            champs_pods(s + "/1", hb, 3, 3, None, 0)
            # Au premier passage, le détail par source dit la différence « inconnue » du capteur (-1), jamais une
            # somme de -1 sur les pods qui portent la source.
            for src, lus in ((S_A, 1700), (S_B, 20)):
                x = detail_de(f, src) or {}
                if x.get("reads") != lus or any(x.get(k + "_delta") != -1
                                                for k in ("reads", "parsed", "unparsed", "pour", "whitelisted")):
                    faute(s + "/1", f"détail de {src} au premier passage : différences attendues -1, lu {x}")
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_2)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/2", hb, evs, "lit")
            f = hb["fields"]
            for k, v in (("acq_reads", 2020), ("acq_reads_delta", 300), ("acq_parsed_delta", 250),
                         ("acq_unparsed_delta", 50), ("acq_pour_delta", 2), ("acq_whitelisted_delta", 24)):
                egal(s + "/2", f, k, v)
            egal(s + "/2", f, "acq_frozen_sources", [S_B])
            a = detail_de(f, S_A) or {}
            if (a.get("reads"), a.get("reads_delta")) != (2000, 300):
                faute(s + "/2", f"détail de S_A non agrégé sur les trois pods : {a}")
            champs_pods(s + "/2", hb, 3, 3, None, 0)
        ex = execs_par_pod(d)
        if sorted(ex) != TROIS or any(len(v) != 2 for v in ex.values()):
            faute(s, f"attendu UNE exécution par pod et par passage (2 passages) : {ex}")
        for v in ex.values():
            for x in v:
                if not x.endswith(" -c crowdsec-agent -- cscli metrics -o json"):
                    faute(s, f"exécution inattendue dans un pod : {x!r}")
        if lus_dans_etat(bac.etat(d), "agent-a " + S_A) != 1300 or lus_dans_etat(bac.etat(d), "agent-b " + S_B) != 20:
            faute(s, f"état non tenu par pod : {bac.etat(d)!r}")

        # B2 — une source muette dans TOUS les pods lus : refus, comme avant.
        s = "pods/muette_partout"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "aucune_lecture", "source_absente")
            egal(s, hb["fields"], "acq_agent_pods_read", 3)

        # B3 — un pod en échec : les deux autres sont lus et comptés, l'échec est dit (message, sévérité, aveu) ; au
        # passage suivant, le pod revenu ne verse pas ses compteurs d'avant comme des lignes de l'intervalle.
        s = "pods/un_en_echec"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_2, ko_pods=["agent-b"])
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            f = hb["fields"]
            egal(s + "/2", f, "acq_verdict", "lit")
            egal(s + "/2", f, "acq_reads", 1600)
            egal(s + "/2", f, "acq_reads_delta", 300)
            champs_pods(s + "/2", hb, 3, 2, PODS_PARTIELS.format(lus=2, n=3, ko=1, nl=0, nom=AGENT), 1, ko=1)
            if len(aveux_pods(evs)) != 1:
                faute(s + "/2", f"le pod en échec n'est pas avoué : {[(e.get('fields') or {}).get('detail') for e in evs]}")
            elif ACCES_KUBE not in aveux_pods(evs)[0]["fields"]["detail"]:
                faute(s + "/2", f"aveu sans le chemin kube nommé ({ACCES_KUBE!r}) : {aveux_pods(evs)[0]['fields']['detail']!r}")
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_3)
        hb = battement(s + "/3", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/3", hb, evs, "lit")
            egal(s + "/3", hb["fields"], "acq_reads_delta", 100)
            egal(s + "/3", hb["fields"], "acq_frozen_sources", [S_B])
            champs_pods(s + "/3", hb, 3, 3, None, 0)

        # B4 — tous les pods en échec : rien n'est lu, refus `illisible`, dit.
        s = "pods/tous_en_echec"
        d = bac.scenario()
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1, ko_pods=TROIS)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "illisible", "source_illisible")
            champs_pods(s, hb, 3, 0, PODS_PARTIELS.format(lus=0, n=3, ko=3, nl=0, nom=AGENT), 3, ko=3)

        # B5 — au-delà de la borne : vingt pods, seize lus (seize exécutions), quatre comptés non lus, dit.
        s = "pods/au_dela_de_la_borne"
        d = bac.scenario()
        vingt = [f"agent-{i:02d}" for i in range(20)]
        r, evs = bac.passage(d, kube=True, pods="20", pods_liste=vingt,
                             metrics_pods={p: acq({S_A: {"reads": 10, "parsed": 9, "unparsed": 1}}) for p in vingt})
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            egal(s, hb["fields"], "acq_reads", 10 * BORNE_PODS)
            champs_pods(s, hb, 20, BORNE_PODS, PODS_PARTIELS.format(lus=BORNE_PODS, n=20, ko=0, nl=20 - BORNE_PODS,
                                                                     nom=AGENT), 1)
        if sum(len(v) for v in execs_par_pod(d).values()) != BORNE_PODS:
            faute(s, f"exécutions hors borne : {execs_par_pod(d)}")
        # Le plafond que l'en-tête du capteur annonce pour un passage, jugé sur le passage qui exécute le plus (la
        # borne de pods atteinte) : une exécution de plus par pod, ou un repli retenté, le dépasse.
        t = executions_bornees(d)
        if not 1 + BORNE_PODS <= len(t) <= PLAFOND_D_EXECUTIONS:
            faute(s, f"{len(t)} exécutions bornées pour ce passage (attendu la sonde et {BORNE_PODS} pods au moins, "
                     f"{PLAFOND_D_EXECUTIONS} au plus, le plafond de l'en-tête du capteur)")

        # B6 — la ressource annonce plus de pods que la liste n'en rend : le reste est compté non lu.
        s = "pods/statut_plus_que_liste"
        d = bac.scenario()
        r, evs = bac.passage(d, kube=True, pods="4", pods_liste=TROIS, metrics_pods=P3_1)
        hb = battement(s, r, evs, declares)
        if hb:
            champs_pods(s, hb, 4, 3, PODS_PARTIELS.format(lus=3, n=4, ko=0, nl=1, nom=AGENT), 1)

        # B7 — un pod terminé (`Succeeded`/`Failed`) n'est pas un agent : ni compté, ni exécuté.
        s = "pods/pod_termine_ignore"
        d = bac.scenario()
        r, evs = bac.passage(d, kube=True, pods="2",
                             pods_liste=["agent-a", "agent-b Succeeded", "agent-c", "agent-d Failed"],
                             metrics_pods=dict(P3_1, **{"agent-d": acq({S_A: C_A2})}))
        hb = battement(s, r, evs, declares)
        if hb:
            champs_pods(s, hb, 2, 2, None, 0)
            egal(s, hb["fields"], "acq_reads", 1300)
        if sorted(execs_par_pod(d)) != ["agent-a", "agent-c"]:
            faute(s, f"pod terminé exécuté (Succeeded ou Failed) : {execs_par_pod(d)}")

        # B8 — trois pods ; au second passage SEUL agent-c, le DERNIER par ordre de nom, lit : la différence est la
        # SOMME des différences des pods (garder celle du premier pod rendrait `aucune_lecture`).
        s = "pods/seul_le_dernier_lit"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=dict(P3_1, **{
            "agent-c": acq({S_A: {"reads": 600, "parsed": 560, "unparsed": 40, "pour": 3, "whitelisted": 25}})}))
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "lit")
            f = hb["fields"]
            for k, v in (("acq_reads", 2020), ("acq_reads_delta", 300), ("acq_parsed_delta", 280),
                         ("acq_unparsed_delta", 20), ("acq_pour_delta", 2), ("acq_whitelisted_delta", 5),
                         ("acq_counters_reset", False)):
                egal(s, f, k, v)
            egal(s, f, "acq_frozen_sources", [S_B])
            a = detail_de(f, S_A) or {}
            if (a.get("reads"), a.get("reads_delta")) != (2000, 300):
                faute(s, f"détail de S_A : différence non sommée sur les trois pods : {a}")

        # B9 — un pod AUTRE que le premier redémarre (ses compteurs baissent) : `acq_counters_reset` vrai, sa différence
        # vaut sa valeur courante, ajoutée à celle des autres pods.
        s = "pods/redemarrage_d_un_autre_pod"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=dict(P3_2, **{
            "agent-c": acq({S_A: {"reads": 50, "parsed": 45, "unparsed": 5}})}))
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "lit")
            egal(s, hb["fields"], "acq_counters_reset", True)
            egal(s, hb["fields"], "acq_reads_delta", 350)
            a = detail_de(hb["fields"], S_A) or {}
            if a.get("reads_delta") != 350:
                faute(s, f"détail de S_A après redémarrage d'agent-c : {a}")

        # B10 — production k3s : UN pod lu par la liste, tout part en liste blanche. La répartition vient de la sortie
        # de ce pod (section `whitelists`), et la cause mandataire est dite.
        s = "pods/un_pod_liste_blanche"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"],
                    metrics_pods={"agent-a": avec_wl({S_A: C_A1}, {PRIVEE: 80})})
        r, evs = bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"], env_sup=IMMEDIAT, metrics_pods={
            "agent-a": avec_wl({S_A: {"reads": 1100, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 188}},
                               {PRIVEE: 180})})
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "tout_en_liste_blanche", "forme_inconnue")
            msg = hb.get("message") or ""
            for m in (REP_FENETRE + " " + PRIVEE + " : 100", PHRASE_MANDATAIRE):
                if m not in msg:
                    faute(s, f"{m!r} absent du message : {msg!r}")
            champs_pods(s, hb, 1, 1, None, 3)

        # B11 — répartition par liste blanche sur trois pods lus par la liste : sommée par nœud sur les pods lus, état
        # tenu par pod (`<pod> <nœud>`), entrées du pod en échec GARDÉES, celles d'un pod disparu de la liste OUBLIÉES
        # (acquisition et listes blanches).
        s = "pods/liste_blanche_par_pod"
        d = bac.scenario()
        quatre = TROIS + ["agent-d"]
        avant = avec_wl({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 5, "whitelisted": 50}}, {PRIVEE: 50})
        apres = avec_wl({S_A: {"reads": 1100, "parsed": 1000, "unparsed": 100, "pour": 6, "whitelisted": 150}},
                        {PRIVEE: 150})
        bac.passage(d, kube=True, pods="4", pods_liste=quatre, metrics_pods={p: avant for p in quatre})
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, ko_pods=["agent-c"],
                             metrics_pods={p: apres for p in TROIS})
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "surtout_liste_blanche")
            msg = hb.get("message") or ""
            if REP_FENETRE + " " + PRIVEE + " : 200" not in msg:
                faute(s, f"répartition non sommée par nœud sur les pods lus : {msg!r}")
            champs_pods(s, hb, 3, 2, PODS_PARTIELS.format(lus=2, n=3, ko=1, nl=0, nom=AGENT), 2, ko=1)
        voulu_wl = {"agent-a " + PRIVEE: 150, "agent-b " + PRIVEE: 150, "agent-c " + PRIVEE: 50}
        if etat_json(bac, d, WL_ETAT) != voulu_wl:
            faute(s, f"état des listes blanches : attendu {voulu_wl}, lu {bac.etat(d, WL_ETAT)!r}")
        e = etat_json(bac, d) or {}
        if sorted(e) != sorted("agent-" + x + " " + S_A for x in "abc") or lus_dans_etat(bac.etat(d), "agent-c " + S_A) != 1000:
            faute(s, f"état d'acquisition : pod en échec gardé, pod disparu oublié, attendu ; lu {bac.etat(d)!r}")

        # B12 — statut de la ressource illisible, trois pods listés : trois pods existent (le plus grand des deux).
        s = "pods/statut_illisible_liste_lue"
        d = bac.scenario()
        r, evs = bac.passage(d, kube=True, pods_liste=TROIS, metrics_pods=P3_1)
        hb = battement(s, r, evs, declares)
        if hb:
            champs_pods(s, hb, 3, 3, None, 0)

        # B13 — la sortie d'UN pod n'est pas un objet JSON (texte d'un cscli ancien, deux objets à la suite, un tableau
        # JSON, nu ou qui enveloppe un objet) : ce pod est en échec, les deux autres sont lus et comptés ; l'acquisition
        # n'est pas illisible pour autant.
        texte = "Acquisition Metrics:\n+--------+-------+\n| Source | Lines |\n+--------+-------+\n"
        for nom, sortie in (("sortie_texte", texte), ("deux_objets", acq({S_A: C_B}) + acq({S_A: C_B})),
                            ("tableau_json", "[1,2]"), ("tableau_d_un_objet", "[" + acq({S_A: C_B}) + "]")):
            s = "pods/" + nom
            d = bac.scenario()
            r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=dict(P3_1, **{"agent-b": sortie}))
            hb = battement(s, r, evs, declares)
            if hb:
                egal(s, hb["fields"], "acq_verdict", "premier_passage")
                egal(s, hb["fields"], "acq_reads", 1300)
                champs_pods(s, hb, 3, 2, PODS_PARTIELS.format(lus=2, n=3, ko=1, nl=0, nom=AGENT), 1, ko=1)
                if len(aveux_pods(evs)) != 1:
                    faute(s, "pod à la sortie illisible non avoué")

        # B14 — sorties lues, calcul en échec (un compteur non numérique dans un pod) : refus `illisible`, aucun pod
        # dit lu, les sorties dites « lues mais illisibles ».
        s = "pods/calcul_en_echec"
        d = bac.scenario()
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS,
                             metrics_pods=dict(P3_1, **{"agent-b": acq({S_A: {"reads": "beaucoup"}})}))
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "illisible", "forme_inconnue")
            champs_pods(s, hb, 3, 0, PODS_ILLISIBLES.format(ko=0, ill=3, nl=0, n=3, nom=AGENT), 3)

        # B15 — sélecteur que la liste ne sait pas suivre (`matchExpressions`, ou valeur d'étiquette hors forme) ; nom
        # de pod hors forme : la liste est illisible, UN pod est lu par la ressource, et c'est dit.
        for nom, kw in (("selecteur_match_expressions", {"match_expr": True, "pods": "3", "pods_liste": TROIS}),
                        ("selecteur_hors_forme", {"sel_hostile": True, "pods": "3", "pods_liste": TROIS}),
                        ("nom_de_pod_hors_forme", {"pods": "3", "pods_liste": ["agent-a", "Agent-B", "agent-c"]})):
            s = "pods/" + nom
            d = bac.scenario()
            r, evs = bac.passage(d, M1, kube=True, metrics_pods=P3_1, **kw)
            hb = battement(s, r, evs, declares)
            if hb:
                egal(s, hb["fields"], "acq_reads", 1050)
                champs_pods(s, hb, 3, 1, PODS_LUS_SUR.format(lus=1, n=3, nom=AGENT), 1)
            if execs_par_pod(d):
                faute(s, f"pods exécutés malgré une liste illisible : {execs_par_pod(d)}")

        # D — UN pod, lu par la liste : battement IDENTIQUE à l'octet à celui du capteur d'avant (un pod lu par la
        # ressource), et l'état garde sa forme d'avant (clé = source).
        s = "pods/un_seul_octet"
        d = bac.scenario()
        bac.passage(d, M1, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": M1})
        r, evs = bac.passage(d, M2, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": M2})
        hb = battement(s, r, evs, declares)
        if hb:
            if list(hb["fields"].items()) != K1_CHAMPS:
                faute(s, f"champs du battement changés : {list(hb['fields'].items())}")
            egal(s, hb, "message", K1_MESSAGE)
            egal(s, hb, "severity", 0)
            sans_config(s, evs)
        if lus_dans_etat(bac.etat(d), S_A) != 1300:
            faute(s, f"état d'un seul pod hors de sa forme d'avant : {bac.etat(d)!r}")

        # C — repli sur la LAPI (aucune ressource d'agent) : la LAPI porte l'acquisition, ses pods sont lus et dits
        # sous les mêmes champs.
        deux = ["lapi-a", "lapi-b"]
        lapi = {"lapi-a": acq({S_A: C_A1}), "lapi-b": acq({S_A: C_C})}
        for nom, kw, lus, phrase, sev in (
                ("deux_lus", {}, 2, None, 0),
                ("un_en_echec", {"ko_pods": ["lapi-b"]}, 1, PODS_PARTIELS.format(lus=1, n=2, ko=1, nl=0, nom=LAPI), 1)):
            s = "repli_lapi/" + nom
            d = bac.scenario()
            r, evs = bac.passage(d, kube=True, sans_agent=True, pods="2", pods_liste=deux, metrics_pods=lapi, **kw)
            hb = battement(s, r, evs, declares)
            if hb:
                egal(s, hb["fields"], "acq_verdict", "premier_passage")
                egal(s, hb["fields"], "acq_reads", 1300 if lus == 2 else 1000)
                champs_pods(s, hb, 2, lus, phrase, sev, ko=2 - lus)
            ex = execs_par_pod(d)
            if sorted(ex) != deux or any(v != [f"-n crowdsec exec pod/{p} -- cscli metrics -o json"] for p, v in ex.items()):
                faute(s, f"pods de la LAPI non lus un par un : {ex}")
        # Repli sur la LAPI, liste illisible : UN pod lu par le Deployment, et il le dit — jamais « complet ».
        s = "repli_lapi/liste_illisible"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, kube=True, sans_agent=True, pods="2")
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_reads", 1050)
            champs_pods(s, hb, 2, 1, PODS_LUS_SUR.format(lus=1, n=2, nom=LAPI), 1)

        # A — Docker : `PLUME_CSCLI="docker exec crowdsec cscli"` contre un faux `docker`. Le battement porte les
        # compteurs du conteneur, sans champ de pods ; un conteneur arrêté est un aveu nommé, jamais un battement calme.
        s = "docker/sain"
        d = bac.scenario()
        bac.passage(d, M1, docker=True)
        r, evs = bac.passage(d, M2, docker=True)
        hb = battement(s, r, evs, declares)
        if hb:
            if list(hb["fields"].items()) != SAIN2_CHAMPS:
                faute(s, f"battement Docker différent de celui d'un cscli local : {list(hb['fields'].items())}")
            egal(s, hb, "message", SAIN2_MESSAGE)
            sans_config(s, evs)
        with open(os.path.join(d, "cs", "docker.log")) as fh:
            journal = fh.read()
        if "exec crowdsec cscli metrics show acquisition -o json" not in journal:
            faute(s, f"compteurs non lus dans le conteneur : {journal!r}")
        s = "docker/conteneur_arrete"
        d = bac.scenario()
        bac.passage(d, M1, docker=True)
        r, evs = bac.passage(d, M2, docker=True, docker_ko=True)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "illisible", "source_illisible")
            if "INJOIGNABLE" not in (hb.get("message") or ""):
                faute(s, f"conteneur arrêté sans « INJOIGNABLE » : {hb.get('message')!r}")
            egal(s, hb["fields"], "agent_ready", False)
            egal(s, hb["fields"], "lapi_ok", False)
            ko = [e for e in evs if e.get("category") == "config"
                  and "hub/agent" in ((e.get("fields") or {}).get("detail") or "")]
            if len(ko) != 1 or "commande PLUME_CSCLI (docker)" not in ko[0]["fields"]["detail"]:
                faute(s, f"échec de la commande Docker non avoué sous son nom : {[(e.get('fields') or {}).get('detail') for e in evs]}")
    finally:
        bac.nettoyer()
    return bac.n


# L'aveu d'un repli sur la LAPI : pas d'agent distinct, l'agent est lu par le même chemin que la LAPI.
ACCES_KUBE_REPLI = "(acces : LAPI par exec kube dans deploy/crowdsec-lapi, agent par exec kube dans deploy/crowdsec-lapi)"
ACCES_NATIF = "(acces : LAPI par cscli local, agent par cscli local)"


def journal_k3s(d):
    p = os.path.join(d, "cs", "k3s.log")
    if not os.path.exists(p):
        return []
    with open(p) as fh:
        return fh.read().splitlines()


def aveux_hub(evs):
    return [e for e in evs if e.get("category") == "config"
            and "hub/agent" in ((e.get("fields") or {}).get("detail") or "")]


def hote_k3s_commande_et_ordre(capteur, declares):
    bac = Bac(capteur)
    try:
        # H1 — hôte k3s (`k3s kubectl`, pas de `kubectl`), repli sur la LAPI : chaque pod du Deployment de la LAPI est
        # lu, par `k3s`, et dit sous les champs de pods ; un pod en échec est dit, et l'aveu nomme le chemin kube.
        deux = ["lapi-a", "lapi-b"]
        lapi = {"lapi-a": acq({S_A: C_A1}), "lapi-b": acq({S_A: C_C})}
        for nom, kw, lus, phrase, sev in (
                ("deux_lus", {}, 2, None, 0),
                ("un_en_echec", {"ko_pods": ["lapi-b"]}, 1, PODS_PARTIELS.format(lus=1, n=2, ko=1, nl=0, nom=LAPI), 1)):
            s = "k3s/repli_lapi/" + nom
            d = bac.scenario()
            r, evs = bac.passage(d, k3s=True, sans_agent=True, pods="2", pods_liste=deux, metrics_pods=lapi, **kw)
            hb = battement(s, r, evs, declares)
            if hb:
                egal(s, hb["fields"], "acq_verdict", "premier_passage")
                egal(s, hb["fields"], "acq_reads", 1300 if lus == 2 else 1000)
                champs_pods(s, hb, 2, lus, phrase, sev, ko=2 - lus)
                if lus < 2:
                    av = aveux_pods(evs)
                    if len(av) != 1 or ACCES_KUBE_REPLI not in av[0]["fields"]["detail"]:
                        faute(s, f"pod de la LAPI en échec non avoué sous le chemin kube {ACCES_KUBE_REPLI!r} : "
                                 f"{[(e.get('fields') or {}).get('detail') for e in evs]}")
            k3s = journal_k3s(d)
            for p in deux:
                if f"kubectl -n crowdsec exec pod/{p} -- cscli metrics -o json" not in k3s:
                    faute(s, f"pod {p} de la LAPI non lu par `k3s kubectl` : {k3s}")
            ex = execs_par_pod(d)
            if sorted(ex) != deux or any(len(v) != 1 for v in ex.values()):
                faute(s, f"pods de la LAPI non lus un par un : {ex}")

        # H2 — hôte k3s, agent en DaemonSet : chaque pod de l'agent est lu par `k3s`, un pod en échec est dit et avoué
        # sous le chemin kube.
        s = "k3s/pods/un_en_echec"
        d = bac.scenario()
        r, evs = bac.passage(d, k3s=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1, ko_pods=["agent-b"])
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            egal(s, hb["fields"], "acq_reads", 1300)
            champs_pods(s, hb, 3, 2, PODS_PARTIELS.format(lus=2, n=3, ko=1, nl=0, nom=AGENT), 1, ko=1)
            av = aveux_pods(evs)
            if len(av) != 1 or ACCES_KUBE not in av[0]["fields"]["detail"]:
                faute(s, f"pod de l'agent en échec non avoué sous le chemin kube {ACCES_KUBE!r} : "
                         f"{[(e.get('fields') or {}).get('detail') for e in evs]}")
        k3s = journal_k3s(d)
        for p in TROIS:
            if f"kubectl -n crowdsec exec pod/{p} -c crowdsec-agent -- cscli metrics -o json" not in k3s:
                faute(s, f"pod {p} de l'agent non lu par `k3s kubectl` : {k3s}")

        # H3 — premier mot de `PLUME_CSCLI` porteur d'un chemin (répertoire inventé du bac) : l'aveu d'une commande en
        # échec ne dit que le NOM de fichier, assaini (un caractère hors nom le rend `?`) ; le répertoire n'apparaît
        # nulle part dans ce que le capteur émet.
        for nom, dit in ((NOM_COMMANDE_PROPRE, NOM_COMMANDE_PROPRE), (NOM_COMMANDE_HORS_NOM, "?")):
            s = "commande_reglee/chemin/" + nom
            d = bac.scenario()
            r, evs = bac.passage(d, M1, commande=nom, docker_ko=True)
            hb = battement(s, r, evs, declares)
            if hb:
                av = aveux_hub(evs)
                acces = f"(acces : LAPI par commande PLUME_CSCLI ({dit}), agent par commande PLUME_CSCLI ({dit}))"
                if len(av) != 1 or acces not in av[0]["fields"]["detail"]:
                    faute(s, f"commande en échec non avouée sous {acces!r} : "
                             f"{[(e.get('fields') or {}).get('detail') for e in evs]}")
            emis = json.dumps(evs, ensure_ascii=False)
            for morceau in (REP_COMMANDE.split("/")[0], bac.racine) + ((NOM_COMMANDE_HORS_NOM,) if dit == "?" else ()):
                if morceau in emis:
                    faute(s, f"{morceau!r} émis par le capteur : le chemin ou le nom brut de la commande sort")

        # H4 — `cscli` natif (dans le PATH, sans `PLUME_CSCLI`) : une lecture en échec est avouée sous « cscli local ».
        s = "cscli_natif/aveu_nomme"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, natif=True, hub_ko=True)
        hb = battement(s, r, evs, declares)
        if hb:
            if {"acq_agent_pods", "acq_agent_pods_read", "acq_agent_pods_failed"} & set(hb["fields"]):
                faute(s, f"champs de pods sur un cscli natif : {hb['fields']}")
            av = aveux_hub(evs)
            if len(av) != 1 or ACCES_NATIF not in av[0]["fields"]["detail"]:
                faute(s, f"lecture en échec non avouée sous {ACCES_NATIF!r} : "
                         f"{[(e.get('fields') or {}).get('detail') for e in evs]}")

        # H5 — l'API rend les noms de pods dans le DÉSORDRE, et dans un ordre différent d'un passage à l'autre : les pods
        # lus dans la borne sont les mêmes à chaque passage (les seize premiers par nom), et la différence ne compte
        # pas comme lignes de l'intervalle le cumul d'un pod qui n'était pas lu au passage précédent.
        s = "pods/ordre_de_l_api"
        d = bac.scenario()
        vingt = [f"agent-{i:02d}" for i in range(20)]
        seize = vingt[:BORNE_PODS]
        avant = {p: acq({S_A: {"reads": 10, "parsed": 9, "unparsed": 1}}) for p in vingt}
        apres = dict(avant, **{"agent-00": acq({S_A: {"reads": 17, "parsed": 15, "unparsed": 2}})})
        bac.passage(d, kube=True, pods="20", pods_liste=vingt[::-1], metrics_pods=avant)
        ex1 = execs_par_pod(d)
        r, evs = bac.passage(d, kube=True, pods="20", pods_liste=vingt[1::2] + vingt[::2], metrics_pods=apres)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "lit")
            egal(s, hb["fields"], "acq_reads_delta", 7)
            champs_pods(s, hb, 20, BORNE_PODS, PODS_PARTIELS.format(lus=BORNE_PODS, n=20, ko=0, nl=20 - BORNE_PODS,
                                                                     nom=AGENT), 1)
        if sorted(ex1) != seize:
            faute(s, f"premier passage : pods lus hors des seize premiers par nom : {sorted(ex1)}")
        ex = execs_par_pod(d)
        if sorted(ex) != seize or any(len(v) != 2 for v in ex.values()):
            faute(s, f"second passage : pods lus hors des seize premiers par nom : {sorted(ex)}")
    finally:
        bac.nettoyer()
    return bac.n


# --- P10.32-g, restes de la vague CP : délai d'exécution, forme de l'état, ensemble de pods qui change, échecs -------
# Les phrases que le battement doit porter, à l'octet de leur libellé.
PODS_COUPES = ("— acquisition : {n} pod(s) {nom} coupé(s) par le délai de 10 s par exécution (un passage lit au plus 16 "
               "pods, 10 s chacun)")
COUPEES = "— exécution(s) coupée(s) par le délai de 10 s :{liste}"
SANS_DELAI = ("— exécutions sans délai : l'outil timeout est absent ou inutilisable, une exécution qui ne rend pas retient "
              "le passage")
ANCIENNE_FORME = ("— acquisition : état d'un pod unique à l'ancienne forme, non attribuable à l'un des {n} pods lus : "
                  "aucune différence ce passage, l'état est posé par pod")
ANONYME = ("— acquisition : état tenu par pod, lecture sans nom de pod : aucune différence ce passage, l'état est posé "
           "sous la source seule")
JAMAIS_LUS = "— acquisition : pod(s) {nom} déjà listé(s) mais jamais lu(s) ({pods}) : aucune différence ce passage"
HORS_ETAT = "— acquisition : pod(s) {nom} absent(s) d'un état tronqué ({pods}) : aucune différence ce passage"
DISPARUS = ("— acquisition : {k} pod(s) {nom} disparu(s) de la liste ({pods}) : leurs compteurs quittent les totaux, sans "
            "remise à zéro du moteur")
NEUFS = "— acquisition : {k} pod(s) {nom} neuf(s), lu(s) depuis zéro ({pods})"
RETIRES = "— acquisition : état de {k} pod(s) {nom} non lu(s) retiré (au plus 64 pods dans l'état)"
BORNE_ETAT = 64
# La marque qui nomme le pod unique lu par la liste, à côté de ses compteurs tenus sous la source seule (un objet vide).
MARQUE = " pod-unique "
C_40 = {"reads": 40, "parsed": 36, "unparsed": 4}


def compteurs(c):
    """Les compteurs d'une source tels que l'état les tient : les cinq clés, dans leur ordre, 0 pour une absente."""
    return {k: c.get(k, 0) for k in ("reads", "parsed", "unparsed", "pour", "whitelisted")}


def etat_compact(e):
    """L'état d'acquisition tel que le capteur l'écrit (`jq -c`, sans fin de ligne), pour une comparaison à l'octet."""
    return json.dumps(e, separators=(",", ":"), ensure_ascii=False)


def journal(d, nom):
    p = os.path.join(d, "cs", nom)
    if not os.path.exists(p):
        return []
    with open(p) as fh:
        return fh.read().splitlines()


def pods_de_l_etat(e):
    """Pods qui ont une entrée (compteurs ou marque) dans l'état d'acquisition."""
    return {k.split(" ")[0] for k in (e or {}) if " " in k and k.split(" ")[0]}


def bornees(s, d, kube=True):
    """Chaque exécution passe par l'outil de délai, sous la constante du capteur : une ligne de la cale par appel kube,
    plus la sonde de l'outil."""
    t = journal(d, "timeout.log")
    if not t or any(x != DELAI_CAPTEUR for x in t):
        faute(s, f"délais demandés à l'outil : {t} (attendu {DELAI_CAPTEUR!r} à chaque exécution)")
    if kube and len(t) != len(journal(d, "kubectl.log")) + 1:
        faute(s, f"{len(journal(d, 'kubectl.log'))} appel(s) kube pour {len(t)} passage(s) par l'outil de délai (attendu un "
                 f"de plus : la sonde) : une exécution n'est pas bornée")


def message_a(s, hb, *phrases, sans=()):
    msg = hb.get("message") or ""
    for p in phrases:
        if p not in msg:
            faute(s, f"{p!r} absent du message : {msg!r}")
    for p in sans:
        if p in msg:
            faute(s, f"{p!r} dit à tort : {msg!r}")


def delai_forme_ensemble(capteur, declares):
    bac = Bac(capteur)
    try:
        # A1 — un pod qui ne rend pas : coupé par le délai, compté en échec (champ et message), les deux autres lus et
        # comptés, le battement part, le passage est borné.
        s = "delai/pod_qui_ne_rend_pas"
        d = bac.scenario()
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1, lent_pods=["agent-b"],
                             delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            egal(s, hb["fields"], "acq_reads", 1300)
            champs_pods(s, hb, 3, 2, PODS_PARTIELS.format(lus=2, n=3, ko=1, nl=0, nom=AGENT), 1, ko=1)
            message_a(s, hb, PODS_COUPES.format(n=1, nom=AGENT))
            if len(aveux_pods(evs)) != 1:
                faute(s, f"pod coupé par le délai non avoué : {[(e.get('fields') or {}).get('detail') for e in evs]}")
            elif "coupee(s) par le delai de 10 s : acquisition/pods" not in aveu_txt(evs):
                faute(s, f"l'aveu ne dit pas la coupure des pods : {aveu_txt(evs)!r}")
            # La coupure d'un pod est dite UNE fois, par sa phrase propre, jamais aussi parmi les exécutions coupées.
            message_a(s, hb, sans=("— exécution(s) coupée(s) par le délai",))
        if bac.duree > 30:
            faute(s, f"passage de {bac.duree:.0f} s : le délai ne borne pas l'exécution")
        bornees(s, d)

        # A2 — un pod qui ne rend pas, lu par la ressource (liste illisible) : ce pod est en échec, l'acquisition est
        # illisible, le repli `metrics -o json` n'est pas retenté après la coupure.
        s = "delai/ressource_qui_ne_rend_pas"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, kube=True, pods="3", lent=["metrics"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "illisible", "source_illisible")
            champs_pods(s, hb, 3, 0, PODS_LUS_SUR.format(lus=0, n=3, nom=AGENT), 3, ko=1)
            message_a(s, hb, COUPEES.format(liste=" acquisition"))
        if any(x.endswith("cscli metrics -o json") for x in journal(d, "kubectl.log")):
            faute(s, f"repli retenté après une coupure : {journal(d, 'kubectl.log')}")
        bornees(s, d)

        # A3 — hors cluster (`PLUME_CSCLI`) : l'acquisition ne rend pas. Refus `illisible`, aveu nommé qui dit le délai,
        # pas de repli après la coupure, aucun champ de pods.
        s = "delai/acquisition_hors_cluster"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, lent=["metrics"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "illisible", "source_illisible")
            message_a(s, hb, COUPEES.format(liste=" acquisition"))
            if {"acq_agent_pods", "acq_agent_pods_read", "acq_agent_pods_failed"} & set(hb["fields"]):
                faute(s, f"champs de pods hors cluster : {hb['fields']}")
            ko = [(e.get("fields") or {}).get("detail") or "" for e in evs if e.get("category") == "config"]
            if not any("acquisition" in x and "coupee(s) par le delai de 10 s : acquisition" in x for x in ko):
                faute(s, f"coupure de l'acquisition non avouée sous son nom : {ko}")
        if "metrics -o json" in journal(d, "cscli.log"):
            faute(s, f"repli retenté après une coupure : {journal(d, 'cscli.log')}")
        bornees(s, d, kube=False)

        # A4 — les alertes ne rendent pas (LAPI) : `lapi_ok` faux, aveu nommé, le reste du battement est lu.
        s = "delai/alertes"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, lent=["alertes"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "lapi_ok", False)
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            message_a(s, hb, COUPEES.format(liste=" alertes/LAPI"))
            ko = [(e.get("fields") or {}).get("detail") or "" for e in evs if e.get("category") == "config"]
            if not any("alertes/LAPI" in x and "coupee(s) par le delai de 10 s : alertes/LAPI" in x for x in ko):
                faute(s, f"coupure des alertes non avouée sous son nom : {ko}")

        # A5 — `cscli` natif, le hub ne rend pas : agent dit injoignable, aveu nommé.
        s = "delai/natif_hub"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, natif=True, lent=["hub"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "agent_ready", False)
            message_a(s, hb, "INJOIGNABLE", COUPEES.format(liste=" hub/agent"))
        bornees(s, d, kube=False)

        # A6 — l'outil de délai manque : battement d'avant, plus une phrase qui le dit — jamais un délai cru posé.
        s = "delai/sans_outil"
        d = bac.scenario()
        bac.passage(d, M1, sans_delai=True)
        r, evs = bac.passage(d, M2, sans_delai=True)
        hb = battement(s, r, evs, declares)
        if hb:
            if list(hb["fields"].items()) != SAIN2_CHAMPS:
                faute(s, f"champs changés sans outil de délai : {list(hb['fields'].items())}")
            egal(s, hb, "message", SAIN2_MESSAGE + " " + SANS_DELAI)
            egal(s, hb, "severity", 0)
        # … et avec l'outil, la phrase n'est pas dite.
        s = "delai/avec_outil"
        d = bac.scenario()
        bac.passage(d, M1)
        r, evs = bac.passage(d, M2)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb, "message", SAIN2_MESSAGE)
        bornees(s, d, kube=False)

        # B1 — d'un pod (état à l'ancienne forme, clé = source) à trois : l'ancien état n'est attribuable à aucun pod
        # sans deviner. Aucune différence, verdict de premier passage, cause dite ; état posé par pod ; le passage
        # suivant compte exactement.
        s = "forme/un_vers_plusieurs"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": acq({S_A: C_A1})})
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_2)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/2", hb, evs, "premier_passage")
            for k in ("reads", "parsed", "unparsed", "pour", "whitelisted"):
                egal(s + "/2", hb["fields"], f"acq_{k}_delta", -1)
            egal(s + "/2", hb["fields"], "acq_counters_reset", False)
            message_a(s + "/2", hb, ANCIENNE_FORME.format(n=3), sans=("neuf(s)",))
            champs_pods(s + "/2", hb, 3, 3, ANCIENNE_FORME.format(n=3), 0)
        voulu = sorted(["agent-a " + S_A, "agent-b " + S_A, "agent-b " + S_B, "agent-c " + S_A])
        if sorted(etat_json(bac, d) or {}) != voulu:
            faute(s + "/2", f"état non posé par pod : {bac.etat(d)!r}")
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_3)
        hb = battement(s + "/3", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/3", hb, evs, "lit")
            egal(s + "/3", hb["fields"], "acq_reads_delta", 100)
            champs_pods(s + "/3", hb, 3, 3, None, 0)

        # B2 — de trois pods à un, lu par la liste : le pod restant est NOMMÉ, son état est le sien ; aucune ligne déjà
        # lue n'est comptée neuve, les deux autres sont dits disparus, l'état revient à la clé d'avant (la source).
        s = "forme/plusieurs_vers_un"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": acq({S_A: C_A2})})
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/2", hb, evs, "lit")
            for k, v in (("acq_reads", 1300), ("acq_reads_delta", 300), ("acq_parsed_delta", 250),
                         ("acq_unparsed_delta", 50), ("acq_pour_delta", 2), ("acq_whitelisted_delta", 24),
                         ("acq_counters_reset", False)):
                egal(s + "/2", hb["fields"], k, v)
            champs_pods(s + "/2", hb, 1, 1, DISPARUS.format(k=2, nom=AGENT, pods="agent-b, agent-c"), 0)
        if (etat_json(bac, d) is None or sorted(etat_json(bac, d)) != sorted([S_A, MARQUE + "agent-a"])
                or lus_dans_etat(bac.etat(d), S_A) != 1300):
            faute(s + "/2", f"état d'un pod unique hors de sa forme d'avant (la source seule, et la marque du pod) : "
                            f"{bac.etat(d)!r}")
        r, evs = bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": acq({S_A: C_A3})})
        hb = battement(s + "/3", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/3", hb, evs, "lit")
            egal(s + "/3", hb["fields"], "acq_reads_delta", 100)
            champs_pods(s + "/3", hb, 1, 1, None, 0)

        # B3 — de trois pods à une lecture par la ressource (liste illisible) : aucun nom de pod, l'état par pod n'est
        # pas attribuable. Aucune différence, cause dite, état posé sous la source seule.
        s = "forme/plusieurs_vers_ressource"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, acq({S_A: C_A2}), kube=True, pods="3")
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            egal(s, hb["fields"], "acq_reads_delta", -1)
            message_a(s, hb, ANONYME, PODS_LUS_SUR.format(lus=1, n=3, nom=AGENT))
        if etat_json(bac, d) is None or sorted(etat_json(bac, d)) != [S_A]:
            faute(s, f"état après une lecture par la ressource : {bac.etat(d)!r}")

        # C1 — un pod lu passe au-delà de la borne (un pod de nom plus petit apparaît) : son état est GARDÉ ; quand il
        # repasse sous la borne, seules ses lignes de l'intervalle comptent. Le pod neuf est lu depuis zéro et ses lignes
        # sont comptées ; parti, il est dit disparu et son état retiré.
        s = "etat/pod_hors_borne_garde"
        d = bac.scenario()
        seize = [f"agent-{i:02d}" for i in range(1, 17)]
        base = {p: acq({S_A: {"reads": 10, "parsed": 9, "unparsed": 1}}) for p in seize}
        bac.passage(d, kube=True, pods="16", pods_liste=seize, metrics_pods=base)
        deux = dict(base, **{"agent-00": acq({S_A: {"reads": 4, "parsed": 4}}),
                             "agent-01": acq({S_A: {"reads": 15, "parsed": 13, "unparsed": 2}})})
        r, evs = bac.passage(d, kube=True, pods="17", pods_liste=["agent-00"] + seize, metrics_pods=deux)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            egal(s + "/2", hb["fields"], "acq_verdict", "lit")
            egal(s + "/2", hb["fields"], "acq_reads_delta", 9)
            champs_pods(s + "/2", hb, 17, 16, NEUFS.format(k=1, nom=AGENT, pods="agent-00"), 1)
        if lus_dans_etat(bac.etat(d), "agent-16 " + S_A) != 10:
            faute(s + "/2", f"état du pod au-delà de la borne jeté : {bac.etat(d)!r}")
        trois = dict(deux, **{"agent-16": acq({S_A: {"reads": 13, "parsed": 12, "unparsed": 1}})})
        del trois["agent-00"]
        r, evs = bac.passage(d, kube=True, pods="16", pods_liste=seize, metrics_pods=trois)
        hb = battement(s + "/3", r, evs, declares)
        if hb:
            egal(s + "/3", hb["fields"], "acq_verdict", "lit")
            egal(s + "/3", hb["fields"], "acq_reads_delta", 3)
            champs_pods(s + "/3", hb, 16, 16, DISPARUS.format(k=1, nom=AGENT, pods="agent-00"), 0)
            message_a(s + "/3", hb, sans=("neuf(s)",))
        if "agent-00" in pods_de_l_etat(etat_json(bac, d)):
            faute(s + "/3", f"état d'un pod disparu gardé : {bac.etat(d)!r}")

        # C2 — un pod listé au-delà de la borne et JAMAIS lu entre dans la borne : il existait, son cumul n'est pas fait
        # des lignes de l'intervalle. Aucune différence ce passage, dit ; il est marqué dans l'état dès qu'il est listé.
        s = "etat/pod_jamais_lu"
        d = bac.scenario()
        vingt = [f"agent-{i:02d}" for i in range(20)]
        base = {p: acq({S_A: {"reads": 10, "parsed": 9, "unparsed": 1}}) for p in vingt}
        bac.passage(d, kube=True, pods="20", pods_liste=vingt, metrics_pods=base)
        if pods_de_l_etat(etat_json(bac, d)) != set(vingt):
            faute(s + "/1", f"pods listés non lus absents de l'état : {bac.etat(d)!r}")
        r, evs = bac.passage(d, kube=True, pods="19", pods_liste=vingt[1:], metrics_pods=base)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            egal(s + "/2", hb["fields"], "acq_verdict", "premier_passage")
            egal(s + "/2", hb["fields"], "acq_reads_delta", -1)
            message_a(s + "/2", hb, JAMAIS_LUS.format(nom=AGENT, pods="agent-16"),
                      DISPARUS.format(k=1, nom=AGENT, pods="agent-00"))
        if lus_dans_etat(bac.etat(d), "agent-16 " + S_A) != 10:
            faute(s + "/2", f"état du pod enfin lu non posé : {bac.etat(d)!r}")

        # C3 — l'état est borné : soixante-dix pods listés, seize lus ; au plus 64 pods dans l'état, les six autres
        # retirés et dits. Lus plus tard, ces pods ne sont pas comptés neufs : l'état tronqué ne prouve pas qu'ils le sont.
        s = "etat/borne"
        d = bac.scenario()
        soixante_dix = [f"agent-{i:03d}" for i in range(70)]
        base = {p: acq({S_A: {"reads": 10, "parsed": 9, "unparsed": 1}}) for p in soixante_dix}
        r, evs = bac.passage(d, kube=True, pods="70", pods_liste=soixante_dix, metrics_pods=base)
        hb = battement(s + "/1", r, evs, declares)
        if hb:
            message_a(s + "/1", hb, RETIRES.format(k=6, nom=AGENT))
        if pods_de_l_etat(etat_json(bac, d)) != set(soixante_dix[:BORNE_ETAT]):
            faute(s + "/1", f"état hors borne ({BORNE_ETAT} pods, les premiers par nom) : "
                            f"{sorted(pods_de_l_etat(etat_json(bac, d)))}")
        six = soixante_dix[BORNE_ETAT:]
        r, evs = bac.passage(d, kube=True, pods="6", pods_liste=six, metrics_pods=base)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            egal(s + "/2", hb["fields"], "acq_verdict", "premier_passage")
            egal(s + "/2", hb["fields"], "acq_reads_delta", -1)
            message_a(s + "/2", hb, HORS_ETAT.format(nom=AGENT, pods=", ".join(six)))
        if pods_de_l_etat(etat_json(bac, d)) != set(six):
            faute(s + "/2", f"état après le passage : {bac.etat(d)!r}")

        # D1 — un pod recréé sous un autre nom : l'ancien est dit disparu, le neuf lu depuis zéro et compté ; les totaux
        # baissent, ce n'est pas une remise à zéro du moteur.
        s = "ensemble/pod_recree"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        recree = ["agent-a", "agent-b2", "agent-c"]
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=recree, metrics_pods={
            "agent-a": acq({S_A: C_A2}), "agent-b2": acq({S_A: {"reads": 40, "parsed": 36, "unparsed": 4}}),
            "agent-c": acq({S_A: C_C})})
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "lit")
            for k, v in (("acq_reads", 1640), ("acq_reads_delta", 340), ("acq_counters_reset", False)):
                egal(s, hb["fields"], k, v)
            champs_pods(s, hb, 3, 3, DISPARUS.format(k=1, nom=AGENT, pods="agent-b"), 0)
            message_a(s, hb, NEUFS.format(k=1, nom=AGENT, pods="agent-b2"))
        if "agent-b" in pods_de_l_etat(etat_json(bac, d)):
            faute(s, f"état du pod disparu gardé : {bac.etat(d)!r}")

        # D2 — le pod lu par la ressource (liste illisible) rend du texte, code 0 : sa sortie n'est pas UN objet JSON,
        # elle n'est pas retenue ; ce pod compte en échec (`acq_agent_pods_failed` à 1), comme un pod de la liste.
        s = "pods/ressource_sortie_texte_en_echec"
        d = bac.scenario()
        r, evs = bac.passage(d, "Acquisition Metrics:\n+--------+-------+\n| Source | Lines |\n", kube=True, pods="1")
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "illisible")
            champs_pods(s, hb, 1, 0, PODS_LUS_SUR.format(lus=0, n=1, nom=AGENT), hb.get("severity"), ko=1)
            if hb.get("severity", 0) < 3:
                faute(s, f"sévérité {hb.get('severity')} sur une acquisition illisible, attendu 3 au moins")
        if bac.etat(d) is not None:
            faute(s, f"état posé sur une sortie non retenue : {bac.etat(d)!r}")

        # D3 — trois pods lus par la liste, puis la liste devient illisible (lecture par la ressource) : aucun nom de pod
        # n'est connu ce passage, aucun pod n'est dit disparu (ni neuf) ; état posé sous la source seule.
        s = "ensemble/liste_illisible_aucun_disparu"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, acq({S_A: C_A2}), kube=True, pods="3")
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            egal(s, hb["fields"], "acq_reads_delta", -1)
            message_a(s, hb, ANONYME, PODS_LUS_SUR.format(lus=1, n=3, nom=AGENT), sans=("disparu(s)", "neuf(s)"))
        if etat_json(bac, d) is None or sorted(etat_json(bac, d)) != [S_A]:
            faute(s, f"état après une liste devenue illisible : {bac.etat(d)!r}")

        # D4 — après trois pods, une liste dont un nom (trié après deux noms valides) est hors forme : la liste ENTIÈRE
        # est illisible, pas seulement ce nom. Aucun pod n'est dit disparu à tort, et l'état ne garde aucune entrée par
        # pod à côté des clés par source seule.
        s = "ensemble/nom_hors_forme_liste_videe"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods=P3_1)
        r, evs = bac.passage(d, acq({S_A: C_A2}), kube=True, pods="3", pods_liste=["agent-a", "agent-b", "agent-z_x"],
                             metrics_pods=P3_1)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            egal(s, hb["fields"], "acq_reads_delta", -1)
            message_a(s, hb, ANONYME, PODS_LUS_SUR.format(lus=1, n=3, nom=AGENT), sans=("disparu(s)", "neuf(s)"))
        if etat_json(bac, d) is None or sorted(etat_json(bac, d)) != [S_A] or pods_de_l_etat(etat_json(bac, d)):
            faute(s, f"état après un nom de pod hors forme (attendu la source seule) : {bac.etat(d)!r}")

        # D5 — un pod jamais lu (marqué) et un pod neuf lus au même passage : aucune différence n'est calculée, donc
        # aucun pod n'est annoncé « neuf, lu depuis zéro » (ses lignes ne sont pas comptées ce passage).
        s = "ensemble/neuf_tu_sans_difference"
        d = bac.scenario()
        q4 = ["agent-a", "agent-b", "agent-c", "agent-x"]
        q5 = ["agent-a", "agent-b", "agent-c", "agent-d", "agent-x"]
        base = {p: acq({S_A: {"reads": 10, "parsed": 9, "unparsed": 1}}) for p in q5}
        bac.passage(d, kube=True, pods="4", pods_liste=q4, ko_pods=["agent-x"], metrics_pods=base)
        r, evs = bac.passage(d, kube=True, pods="5", pods_liste=q5, metrics_pods=base)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "premier_passage")
            egal(s, hb["fields"], "acq_reads_delta", -1)
            champs_pods(s, hb, 5, 5, JAMAIS_LUS.format(nom=AGENT, pods="agent-x"), 0)
            message_a(s, hb, sans=("neuf(s)", "agent-d"))

        # D6 — un pod UNIQUE recréé sous un autre nom est traité comme au-delà d'un pod (ce témoin épinglait l'inverse :
        # une remise à zéro sans nom) : la marque de l'état nomme le pod parti, dit disparu, le pod neuf est lu depuis
        # zéro et nommé, les totaux qui baissent ne sont pas une remise à zéro ; ses compteurs restent sous la source
        # seule, à côté de la marque du pod neuf.
        s = "ensemble/pod_unique_recree_nomme"
        d = bac.scenario()
        bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": acq({S_A: C_A2})})
        r, evs = bac.passage(d, kube=True, pods="1", pods_liste=["agent-a2"], metrics_pods={"agent-a2": acq({S_A: C_40})})
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "lit")
            for k, v in (("acq_reads", 40), ("acq_reads_delta", 40), ("acq_parsed_delta", 36), ("acq_counters_reset", False)):
                egal(s, hb["fields"], k, v)
            champs_pods(s, hb, 1, 1, DISPARUS.format(k=1, nom=AGENT, pods="agent-a"), 0)
            message_a(s, hb, NEUFS.format(k=1, nom=AGENT, pods="agent-a2"))
        if bac.etat(d) != etat_compact({S_A: compteurs(C_40), MARQUE + "agent-a2": {}}):
            faute(s, f"état d'un pod unique recréé : attendu ses compteurs sous la source seule et la marque du pod neuf, "
                     f"lu {bac.etat(d)!r}")
    finally:
        bac.nettoyer()
    return bac.n


def aveu_txt(evs):
    """Les détails des aveux du passage (canal de couverture), en un texte."""
    return " | ".join((e.get("fields") or {}).get("detail") or "" for e in evs if e.get("category") == "config")


def court(s, bac):
    if bac.duree > 30:
        faute(s, f"passage de {bac.duree:.0f} s : le délai ne borne pas l'exécution")


def coupures_et_listes_blanches_par_pod(capteur, declares):
    """Chaque exécution bornée dans chaque mode, chaque coupure dite (battement et aveu), aucun repli après une
    coupure ; la répartition par liste blanche lue par pod ; un pod `Pending` n'est pas marqué."""
    bac = Bac(capteur)
    P = PRIVEE
    try:
        # E1 — `cscli` natif, les ALERTES ne rendent pas : coupées, dites, avouées ; le battement part, passage court.
        s = "delai/natif_alertes"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, natif=True, lent=["alertes"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "lapi_ok", False)
            message_a(s, hb, COUPEES.format(liste=" alertes/LAPI"))
            if "coupee(s) par le delai de 10 s : alertes/LAPI" not in aveu_txt(evs):
                faute(s, f"coupure des alertes non avouée : {aveu_txt(evs)!r}")
        court(s, bac)
        bornees(s, d, kube=False)

        # E2 — hôte k3s : la résolution de la LAPI et chaque `cscli` par `k3s kubectl` passent par l'outil de délai.
        s = "borne/hote_k3s"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, k3s=True)
        battement(s, r, evs, declares)
        bornees(s, d)
        if len(journal_k3s(d)) != len(journal(d, "kubectl.log")) or not journal_k3s(d):
            faute(s, f"appels k3s {journal_k3s(d)} hors du journal kube {journal(d, 'kubectl.log')}")

        # E3 — hôte k3s, les alertes ne rendent pas : coupées, dites, le battement part.
        s = "delai/k3s_alertes"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, k3s=True, lent=["alertes"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            message_a(s, hb, COUPEES.format(liste=" alertes/LAPI"))
        court(s, bac)

        # E4 — agent en Deployment : la résolution par `get deploy` et chaque exécution dans l'agent sont bornées.
        s = "borne/agent_deploy"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, kube=True, agent_deploy=True)
        battement(s, r, evs, declares)
        if "-n crowdsec get deploy crowdsec-agent" not in journal(d, "kubectl.log"):
            faute(s, f"agent en Deployment non résolu : {journal(d, 'kubectl.log')}")
        bornees(s, d)

        # E5 — le journal de l'agent ne rend pas : `scenarios_broken` reste inconnu, la coupure est dite et avouée.
        s = "delai/journal_agent"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, kube=True, lent=["logs"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "scenarios_broken", -1)
            message_a(s, hb, COUPEES.format(liste=" journal/agent"))
            a = aveu_txt(evs)
            if "journal/agent" not in a or "coupee(s) par le delai de 10 s : journal/agent" not in a:
                faute(s, f"coupure du journal non avouée : {a!r}")
        court(s, bac)
        bornees(s, d)

        # E6 — `metrics show whitelists` ne rend pas : coupée, dite, avouée, et le repli `metrics -o json` n'est pas
        # retenté (il attendrait le même processus).
        s = "delai/listes_blanches"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, lent=["wl"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            message_a(s, hb, COUPEES.format(liste=" listes-blanches"))
            if "coupee(s) par le delai de 10 s : listes-blanches" not in aveu_txt(evs):
                faute(s, f"coupure des listes blanches non avouée : {aveu_txt(evs)!r}")
        if "metrics -o json" in journal(d, "cscli.log"):
            faute(s, f"repli retenté après une coupure : {journal(d, 'cscli.log')}")
        court(s, bac)

        # E7 — `metrics show whitelists` en échec simple, son repli ne rend pas : la coupure du repli est dite.
        s = "delai/listes_blanches_repli"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, wl_ko=True, lent=["repli"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        if hb:
            message_a(s, hb, COUPEES.format(liste=" listes-blanches"))
            if "coupee(s) par le delai de 10 s : listes-blanches" not in aveu_txt(evs):
                faute(s, f"coupure du repli des listes blanches non avouée : {aveu_txt(evs)!r}")
        if "metrics -o json" not in journal(d, "cscli.log"):
            faute(s, f"repli non joué après un échec simple : {journal(d, 'cscli.log')}")
        court(s, bac)

        # E8 — sans outil de délai, une commande qui rend d'elle-même le code 124 : un échec, jamais une coupure
        # annoncée (aucun délai n'a été posé).
        s = "delai/sans_outil_code_124"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, sans_delai=True, rc124=["alertes"])
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "lapi_ok", False)
            message_a(s, hb, SANS_DELAI, sans=("coupée(s) par le délai",))
            a = aveu_txt(evs)
            if "alertes/LAPI" not in a or "coupee(s) par le delai" in a:
                faute(s, f"aveu d'un échec 124 sans outil : {a!r}")

        # E9 — la résolution de la LAPI par `k3s kubectl` ne rend pas, sur un hôte qui porte aussi `kubectl` (ce témoin
        # épinglait l'inverse : un aveu `unreachable` et une sortie SANS battement). Le passage continue sans voie vers la
        # `cscli` de la LAPI : le battement part ; les alertes sont en échec, sans exécution, et avouées ; la coupure est
        # dite au battement et dans l'aveu (`resolution/lapi`) ; le second outil n'est pas essayé ; l'agent, résolu par
        # l'outil qui répond, est lu (son seul pod, lu par la liste). Tout le reste est sain : la sévérité 2 est celle de
        # l'aveu qui partait seul, elle ne descend pas ; chaque exécution passe par l'outil de délai.
        s = "delai/resolution_lapi"
        d = bac.scenario()
        r, evs = bac.passage(d, k3s_et_kubectl=True, lent=["get_lapi"], pods="1", pods_liste=["agent-a"],
                             metrics_pods={"agent-a": M1}, delai_banc=45)
        hb = battement(s, r, evs, declares)
        k, k3 = journal(d, "kubectl.log"), journal_k3s(d)
        if [e for e in evs if (e.get("fields") or {}).get("reason") == "unreachable"]:
            faute(s, f"aveu `unreachable` : la résolution coupée sortait le capteur, il continue : {evs}")
        if hb:
            for c, v in (("lapi_ok", False), ("agent_ready", True), ("acq_verdict", "premier_passage"), ("acq_reads", 1050)):
                egal(s, hb["fields"], c, v)
            champs_pods(s, hb, 1, 1, None, 2)
            message_a(s, hb, COUPEES.format(liste=" resolution/lapi"))
            av = [e for e in evs if e.get("category") == "config"]
            a = aveu_txt(evs)
            if (len(av) != 1 or av[0].get("severity") != 2 or "lecture(s) CrowdSec en echec ce passage : alertes/LAPI ;" not in a
                    or "coupee(s) par le delai de 10 s : resolution/lapi (acces : LAPI par aucune voie (resolution de "
                       "deploy/crowdsec-lapi par k3s kubectl coupee par le delai), agent par exec kube dans ds/crowdsec-agent)"
                       not in a):
                faute(s, f"aveu de la résolution de la LAPI coupée : attendu un aveu de sévérité 2 qui nomme les alertes, la "
                         f"coupure et l'absence de voie, lu {[(e.get('severity'), (e.get('fields') or {}).get('detail')) for e in av]}")
        if k.count("-n crowdsec get deploy crowdsec-lapi") != 1 or k3.count("kubectl -n crowdsec get deploy crowdsec-lapi") != 1 \
                or len(k3) != len(k):
            faute(s, f"second outil essayé après une coupure : k3s {k3}, kube {k}")
        if any("deploy/crowdsec-lapi" in x and "-- cscli" in x for x in k):
            faute(s, f"`cscli` exécuté dans la LAPI dont la résolution est coupée : {k}")
        if "-n crowdsec exec pod/agent-a -c crowdsec-agent -- cscli metrics -o json" not in k:
            faute(s, f"l'agent n'est pas lu alors qu'il se résout : {k}")
        court(s, bac)
        bornees(s, d)

        # E10 — la résolution de l'agent (`get ds`) ne rend pas : pas de `get deploy` après la coupure, l'agent n'est
        # pas lu dans la LAPI à sa place ; agent injoignable, acquisition illisible, coupure dite et avouée.
        s = "delai/resolution_agent"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, kube=True, lent=["get_ds"], delai_banc=45)
        hb = battement(s, r, evs, declares)
        k = journal(d, "kubectl.log")
        if hb:
            egal(s, hb["fields"], "agent_ready", False)
            egal(s, hb["fields"], "acq_verdict", "illisible")
            message_a(s, hb, COUPEES.format(liste=" resolution/agent"))
            a = aveu_txt(evs)
            if "journal/agent" not in a or "hub/agent" not in a or "coupee(s) par le delai de 10 s : resolution/agent" not in a:
                faute(s, f"coupure de la résolution de l'agent non avouée : {a!r}")
        if "-n crowdsec get deploy crowdsec-agent" in k:
            faute(s, f"Deployment essayé après la coupure du DaemonSet : {k}")
        if any("deploy/crowdsec-lapi" in x and ("cscli hub" in x or "cscli metrics" in x) for x in k):
            faute(s, f"agent lu dans la LAPI après une résolution coupée : {k}")
        court(s, bac)
        bornees(s, d)

        # E11 — le `get` de la ressource, puis la liste des pods, ne rendent pas : la coupure est dite, la lecture par
        # la ressource reste faite.
        for nom, kw, mot in (("ressource", {}, " pods/ressource"), ("liste", {"pods_liste": TROIS}, " pods/liste")):
            s = "delai/" + nom
            d = bac.scenario()
            r, evs = bac.passage(d, M1, kube=True, pods="3", lent=[nom], delai_banc=45, **kw)
            hb = battement(s, r, evs, declares)
            if hb:
                egal(s, hb["fields"], "acq_reads", 1050)
                message_a(s, hb, COUPEES.format(liste=mot))
            court(s, bac)
            bornees(s, d)

        # W1 — trois pods avec listes blanches, puis un seul lu par la liste : la répartition du pod restant est prise
        # contre SA base (`<pod> <nœud>`), pas recomptée depuis le démarrage.
        s = "listes_blanches_par_pod/plusieurs_vers_un"
        d = bac.scenario()
        av1 = avec_wl({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 5, "whitelisted": 50}}, {P: 50})
        ap1 = avec_wl({S_A: {"reads": 1100, "parsed": 1000, "unparsed": 100, "pour": 5, "whitelisted": 150}}, {P: 150})
        bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods={p: av1 for p in TROIS})
        r, evs = bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": ap1})
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "en_liste_blanche_sous_le_seuil")
            message_a(s, hb, f"{REP_FENETRE} {P} : 100", sans=(f"{P} : 150",))

        # W2 — un pod (état à l'ancienne forme) puis trois : l'acquisition ne calcule pas de différence, la
        # répartition non plus — elle porte sur les totaux depuis le démarrage, et le dit.
        s = "listes_blanches_par_pod/un_vers_plusieurs"
        d = bac.scenario()
        lourd = avec_wl({S_A: {"reads": 1100, "parsed": 1000, "unparsed": 100, "pour": 0, "whitelisted": 950}}, {P: 950})
        bac.passage(d, kube=True, pods="1", pods_liste=["agent-a"], metrics_pods={"agent-a": av1})
        r, evs = bac.passage(d, kube=True, pods="3", pods_liste=TROIS, metrics_pods={p: lourd for p in TROIS})
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "surtout_liste_blanche")
            message_a(s, hb, REP_DEMARRAGE, sans=(REP_FENETRE,))

        # W3 — quatre pods, agent-x (Running) en échec au premier passage : marqué ; au second, lu (jamais lu : aucune
        # différence) pendant qu'agent-b est en échec : les entrées de listes blanches d'agent-b sont GARDÉES.
        s = "listes_blanches_par_pod/pod_en_echec_garde"
        d = bac.scenario()
        q = TROIS + ["agent-x"]
        bac.passage(d, kube=True, pods="4", pods_liste=q, ko_pods=["agent-x"], metrics_pods={p: av1 for p in q})
        e = etat_json(bac, d) or {}
        if "agent-x " not in e:
            faute(s + "/1", f"pod Running en échec non marqué dans l'état : {bac.etat(d)!r}")
        r, evs = bac.passage(d, kube=True, pods="4", pods_liste=q, ko_pods=["agent-b"], metrics_pods={p: ap1 for p in q})
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            egal(s + "/2", hb["fields"], "acq_verdict", "premier_passage")
            message_a(s + "/2", hb, JAMAIS_LUS.format(nom=AGENT, pods="agent-x"))
        w = etat_json(bac, d, WL_ETAT) or {}
        if ("agent-b " + P) not in w:
            faute(s + "/2", f"entrées de listes blanches d'un pod en échec perdues : {bac.etat(d, WL_ETAT)!r}")

        # P1 — un pod `Pending` en échec au premier passage n'est PAS marqué : lu au suivant, il est neuf (compté
        # depuis zéro, dit) et le passage calcule ses différences — un roulement ne coûte pas un passage aveugle.
        s = "etat/pod_pending"
        d = bac.scenario()
        base = {p: acq({S_A: {"reads": 10, "parsed": 9, "unparsed": 1}}) for p in TROIS}
        bac.passage(d, kube=True, pods="4", pods_liste=TROIS + ["agent-x Pending"], ko_pods=["agent-x"],
                    metrics_pods=base)
        if "agent-x" in pods_de_l_etat(etat_json(bac, d)):
            faute(s + "/1", f"pod Pending marqué dans l'état : {bac.etat(d)!r}")
        deux = dict(base, **{"agent-a": acq({S_A: {"reads": 15, "parsed": 13, "unparsed": 2}}),
                             "agent-x": acq({S_A: {"reads": 4, "parsed": 4}})})
        r, evs = bac.passage(d, kube=True, pods="4", pods_liste=TROIS + ["agent-x"], metrics_pods=deux)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            egal(s + "/2", hb["fields"], "acq_verdict", "lit")
            egal(s + "/2", hb["fields"], "acq_reads_delta", 9)
            message_a(s + "/2", hb, NEUFS.format(k=1, nom=AGENT, pods="agent-x"), sans=("jamais lu(s)",))
    finally:
        bac.nettoyer()
    return bac.n


# --- P10.32-g, restes de la vague CQ : le pod unique recréé est nommé, l'absence réelle de voie garde sa sortie -------
def pod_unique_marque_et_voie_absente(capteur, declares):
    """Le pod unique lu par la liste est nommé dans l'état par une marque : recréé sous un autre nom, il est traité comme
    au-delà d'un pod ; le même pod dont les compteurs baissent reste une remise à zéro ; un état sans marque garde la règle
    d'avant et reçoit la marque ; une lecture sans nom de pod ne lit ni ne pose de marque. La LAPI dont la résolution est
    coupée, sans agent distinct : aucune voie vers l'agent, battement présent. L'absence RÉELLE de toute voie garde l'aveu
    `missing-dependency` et la sortie sans battement."""
    bac = Bac(capteur)
    P = PRIVEE
    un = {"pods": "1"}
    try:
        # F1 — la vraie remise à zéro : le MÊME pod unique dont les compteurs baissent. `acq_counters_reset` vrai, aucun pod
        # nommé, la marque du pod gardée.
        s = "ensemble/pod_unique_remise_a_zero"
        d = bac.scenario()
        bac.passage(d, kube=True, pods_liste=["agent-a"], metrics_pods={"agent-a": acq({S_A: C_A2})}, **un)
        r, evs = bac.passage(d, kube=True, pods_liste=["agent-a"], metrics_pods={"agent-a": acq({S_A: C_40})}, **un)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "lit")
            for k, v in (("acq_reads", 40), ("acq_reads_delta", 40), ("acq_counters_reset", True)):
                egal(s, hb["fields"], k, v)
            champs_pods(s, hb, 1, 1, None, 0)
            message_a(s, hb, sans=("agent-a", "disparu(s)", "neuf(s)"))
        if bac.etat(d) != etat_compact({S_A: compteurs(C_40), MARQUE + "agent-a": {}}):
            faute(s, f"état après une remise à zéro du pod unique : {bac.etat(d)!r}")

        # F2 — état posé AVANT la marque (la source seule, comme l'écrivait le capteur d'avant), puis le pod recréé : cet
        # état ne dit pas quel pod il tenait. La règle d'avant (remise à zéro, aucun nom inventé), et la marque posée ; au
        # passage suivant, un pod recréé de nouveau est nommé.
        s = "ensemble/pod_unique_etat_sans_marque"
        d = bac.scenario()
        bac.poser(d, "crowdsec-acquisition.json", etat_compact({S_A: compteurs(C_A2)}))
        r, evs = bac.passage(d, kube=True, pods_liste=["agent-a2"], metrics_pods={"agent-a2": acq({S_A: C_40})}, **un)
        hb = battement(s + "/1", r, evs, declares)
        if hb:
            attendre_sans_refus(s + "/1", hb, evs, "lit")
            for k, v in (("acq_reads_delta", 40), ("acq_counters_reset", True)):
                egal(s + "/1", hb["fields"], k, v)
            champs_pods(s + "/1", hb, 1, 1, None, 0)
            message_a(s + "/1", hb, sans=("agent-a", "disparu(s)", "neuf(s)"))
        if bac.etat(d) != etat_compact({S_A: compteurs(C_40), MARQUE + "agent-a2": {}}):
            faute(s + "/1", f"marque non posée sur un état d'avant : {bac.etat(d)!r}")
        c30 = {"reads": 30, "parsed": 27, "unparsed": 3}
        r, evs = bac.passage(d, kube=True, pods_liste=["agent-a3"], metrics_pods={"agent-a3": acq({S_A: c30})}, **un)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            for k, v in (("acq_verdict", "lit"), ("acq_reads_delta", 30), ("acq_counters_reset", False)):
                egal(s + "/2", hb["fields"], k, v)
            champs_pods(s + "/2", hb, 1, 1, DISPARUS.format(k=1, nom=AGENT, pods="agent-a2"), 0)
            message_a(s + "/2", hb, NEUFS.format(k=1, nom=AGENT, pods="agent-a3"))

        # F3 — état d'avant, pod STABLE : rien à dire. Le battement est celui d'un pod unique à l'octet (`K1_CHAMPS`,
        # `K1_MESSAGE`), aucun aveu ; l'état est celui d'avant, à l'octet, plus la marque, en fin d'objet.
        s = "ensemble/pod_unique_etat_sans_marque_stable"
        d = bac.scenario()
        e1 = {S_A: compteurs(C_A1), S_OLD: compteurs({"reads": 50, "parsed": 40, "unparsed": 10, "whitelisted": 4})}
        bac.poser(d, "crowdsec-acquisition.json", etat_compact(e1))
        r, evs = bac.passage(d, kube=True, pods_liste=["agent-a"], metrics_pods={"agent-a": M2}, **un)
        hb = battement(s, r, evs, declares)
        if hb:
            if list(hb["fields"].items()) != K1_CHAMPS:
                faute(s, f"champs du battement changés : {list(hb['fields'].items())}")
            egal(s, hb, "message", K1_MESSAGE)
            egal(s, hb, "severity", 0)
            sans_config(s, evs)
        e2 = {S_A: compteurs(C_A2), S_OLD: e1[S_OLD], MARQUE + "agent-a": {}}
        if bac.etat(d) != etat_compact(e2):
            faute(s, f"état d'un pod unique stable : attendu {etat_compact(e2)!r}, lu {bac.etat(d)!r}")

        # F4 — lecture par la ressource (liste illisible) puis hors cluster (`PLUME_CSCLI`), sur un état marqué d'un autre
        # pod : la marque n'est pas lue (aucun pod nommé, la différence est calculée contre la source), elle n'est pas
        # prise pour un état par pod (pas de passage sans différence), et elle n'est pas reposée.
        for nom, kw in (("ressource", {"kube": True, "pods": "1"}), ("hors_cluster", {})):
            s = "ensemble/marque_ignoree_sans_nom_de_pod/" + nom
            d = bac.scenario()
            bac.poser(d, "crowdsec-acquisition.json", etat_compact({S_A: compteurs(C_A2), MARQUE + "agent-z": {}}))
            r, evs = bac.passage(d, acq({S_A: C_A3}), **kw)
            hb = battement(s, r, evs, declares)
            if hb:
                attendre_sans_refus(s, hb, evs, "lit")
                for k, v in (("acq_reads_delta", 100), ("acq_parsed_delta", 90), ("acq_counters_reset", False)):
                    egal(s, hb["fields"], k, v)
                message_a(s, hb, sans=("agent-z", "disparu(s)", "neuf(s)", ANONYME))
            if bac.etat(d) != etat_compact({S_A: compteurs(C_A3)}):
                faute(s, f"état après une lecture sans nom de pod (attendu la source seule, sans marque) : {bac.etat(d)!r}")

        # F6 — état marqué d'un nom HORS FORME (` pod-unique Agent X` : majuscule, espace), un pod unique lu par la liste.
        # La marque n'est pas un nom de pod : elle ne se lit pas, la règle d'avant s'applique (différence contre la source,
        # aucun pod nommé), et la marque est remplacée par le pod courant. Sans la validation du nom lu, ce nom passerait
        # pour le pod parti et rendrait la lecture illisible à chaque passage, l'état figé sur la marque hostile.
        s = "ensemble/marque_hors_forme_remplacee"
        d = bac.scenario()
        bac.poser(d, "crowdsec-acquisition.json", etat_compact({S_A: compteurs(C_A2), MARQUE + "Agent X": {}}))
        for i in (1, 2):
            c = C_A3 if i == 1 else {"reads": 1450, "parsed": 1280, "unparsed": 170, "pour": 9, "whitelisted": 120}
            r, evs = bac.passage(d, kube=True, pods_liste=["agent-a"], metrics_pods={"agent-a": acq({S_A: c})}, **un)
            hb = battement(f"{s}/{i}", r, evs, declares)
            if hb:
                attendre_sans_refus(f"{s}/{i}", hb, evs, "lit")
                for k, v in (("acq_reads_delta", 100 if i == 1 else 50), ("acq_counters_reset", False)):
                    egal(f"{s}/{i}", hb["fields"], k, v)
                champs_pods(f"{s}/{i}", hb, 1, 1, None, 0)
                message_a(f"{s}/{i}", hb, sans=("Agent X", "disparu(s)", "neuf(s)"))
            if bac.etat(d) != etat_compact({S_A: compteurs(c), MARQUE + "agent-a": {}}):
                faute(f"{s}/{i}", f"marque hors forme non remplacée par le pod courant : {bac.etat(d)!r}")

        # F5 — listes blanches : le pod unique recréé a sa répartition comptée depuis zéro, comme ses lignes. Le pod neuf
        # a écarté PLUS de lignes que l'ancien : une base prise sur l'ancien nœud retrancherait ses 30.
        s = "listes_blanches_par_pod/pod_unique_recree"
        d = bac.scenario()
        ancien = avec_wl({S_A: {"reads": 1000, "parsed": 900, "unparsed": 100, "pour": 5, "whitelisted": 30}}, {P: 30})
        neuf = avec_wl({S_A: {"reads": 100, "parsed": 100, "pour": 1, "whitelisted": 95}}, {P: 95})
        bac.passage(d, kube=True, pods_liste=["agent-a"], metrics_pods={"agent-a": ancien}, **un)
        r, evs = bac.passage(d, kube=True, pods_liste=["agent-a2"], metrics_pods={"agent-a2": neuf}, **un)
        hb = battement(s, r, evs, declares)
        if hb:
            egal(s, hb["fields"], "acq_verdict", "surtout_liste_blanche")
            egal(s, hb["fields"], "acq_counters_reset", False)
            message_a(s, hb, f"{REP_FENETRE} {P} : 95", DISPARUS.format(k=1, nom=AGENT, pods="agent-a"),
                      NEUFS.format(k=1, nom=AGENT, pods="agent-a2"), sans=(f"{P} : 65",))

        # G1 — la résolution de la LAPI est coupée et il n'y a pas d'agent distinct : l'agent passait par la LAPI, il n'a
        # aucune voie. Battement présent (agent injoignable), aucune exécution dans la LAPI ni lecture de ses pods, le second
        # outil non essayé, l'absence de voie nommée dans l'aveu.
        s = "delai/resolution_lapi_sans_agent"
        d = bac.scenario()
        r, evs = bac.passage(d, k3s_et_kubectl=True, sans_agent=True, lent=["get_lapi"], pods="2",
                             pods_liste=["lapi-a", "lapi-b"], metrics_pods={"lapi-a": M1, "lapi-b": M1}, delai_banc=45)
        hb = battement(s, r, evs, declares)
        k = journal(d, "kubectl.log")
        if hb:
            for c, v in (("agent_ready", False), ("lapi_ok", False), ("acq_verdict", "illisible")):
                egal(s, hb["fields"], c, v)
            if hb.get("severity", 0) < 3:
                faute(s, f"sévérité {hb.get('severity')} : agent sans voie, attendu 3 au moins")
            if {"acq_agent_pods", "acq_agent_pods_read", "acq_agent_pods_failed"} & set(hb["fields"]):
                faute(s, f"champs de pods sans voie vers les pods : {hb['fields']}")
            message_a(s, hb, "INJOIGNABLE", COUPEES.format(liste=" resolution/lapi"))
            a = aveu_txt(evs)
            if ("agent par aucune voie (resolution de deploy/crowdsec-lapi par k3s kubectl coupee par le delai)" not in a
                    or "hub/agent" not in a or "alertes/LAPI" not in a):
                faute(s, f"aveu sans l'absence de voie vers l'agent : {a!r}")
        if any("crowdsec-lapi" in x or "type=lapi" in x for x in k if x != "-n crowdsec get deploy crowdsec-lapi") \
                or k.count("-n crowdsec get deploy crowdsec-lapi") != 1:
            faute(s, f"LAPI lue (ou second outil essayé) après une résolution coupée : {k}")
        court(s, bac)
        bornees(s, d)

        # G2 — l'absence RÉELLE de toute voie : ni `cscli`, ni outil kube. Aucun outil n'a été coupé : l'aveu
        # `missing-dependency` et la sortie sans battement, comme avant.
        # G3 — les deux outils kube présents, la LAPI absente (résolution en échec, sans coupure) : les deux outils sont
        # essayés, et c'est encore l'absence de voie.
        for nom, kw, essais in (("aucun_outil", {"aucun_acces": True}, 0),
                                ("lapi_absente", {"k3s_et_kubectl": True, "sans_lapi": True}, 2)):
            s = "voie_absente/" + nom
            d = bac.scenario()
            r, evs = bac.passage(d, M1, **kw)
            if r.returncode != 0:
                faute(s, f"le capteur sort en {r.returncode} : {r.stderr.strip()[:300]}")
            hb_v = [e for e in evs if e.get("source") == "crowdsec" and e.get("category") == "health"]
            av = [(e.get("fields") or {}) for e in evs if e.get("category") == "config"]
            if hb_v or len(av) != 1 or av[0].get("reason") != "missing-dependency" \
                    or "aucun acces a cscli" not in (av[0].get("detail") or ""):
                faute(s, f"absence réelle de voie : attendu le seul aveu `missing-dependency`, sans battement, lu {evs}")
            if journal(d, "kubectl.log").count("-n crowdsec get deploy crowdsec-lapi") != essais:
                faute(s, f"résolutions de la LAPI : {journal(d, 'kubectl.log')}, attendu {essais}")
    finally:
        bac.nettoyer()
    return bac.n


def epreuve_du_bac(bac):
    d = bac.scenario()
    with open(os.path.join(d, "cs", "metrics"), "w") as f:
        f.write(M1)
    r = subprocess.run([bac.fake, "metrics", "show", "acquisition", "-o", "json"],
                       env={"PATH": bac.bin, "FAKE_CS_DIR": os.path.join(d, "cs")},
                       capture_output=True, text=True)
    if r.returncode != 0 or json.loads(r.stdout) != json.loads(M1):
        refus("le faux cscli ne rend pas les métriques demandées : le bac ne prouverait rien")
    for autre in (["metrics", "show", "parsers", "-o", "json"], ["metrics", "show", "acquisition", "-o", "human"],
                  ["metrics", "-o", "human"], ["metrics", "show", "acquisition"]):
        r = subprocess.run([bac.fake] + autre, env={"PATH": bac.bin, "FAKE_CS_DIR": os.path.join(d, "cs")},
                           capture_output=True, text=True)
        if r.returncode != 0 or "web-a.log" in r.stdout:
            refus(f"le faux cscli ne répond pas à `{' '.join(autre)}` comme un vrai (code 0, sans l'échantillon)")
    open(os.path.join(d, "cs", "metrics_ko"), "w").close()
    r = subprocess.run([bac.fake, "metrics", "-o", "json"],
                       env={"PATH": bac.bin, "FAKE_CS_DIR": os.path.join(d, "cs")},
                       capture_output=True, text=True)
    if r.returncode == 0:
        refus("le faux cscli ne sait pas échouer : le scénario « illisible » ne prouverait rien")


def main():
    capteur = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else CAPTEUR
    if not os.path.isfile(capteur) or not os.path.isfile(LIB):
        refus(f"capteur ou bibliothèque introuvable ({capteur})")
    for o in ("sh", "jq", "timeout"):
        if not shutil.which(o):
            refus(f"`{o}` absent : le capteur ne peut pas être joué")
    declares = champs_declares(capteur)
    if not declares:
        refus("en-tête `# plume-emits: fields=` illisible")
    acq_cles = {"acq_verdict", "acq_sources", "acq_frozen_sources", "acq_counters_reset", "acquisition"}
    acq_cles |= {f"acq_{k}{x}" for k in ("reads", "parsed", "unparsed", "pour", "whitelisted") for x in ("", "_delta")}

    bac = Bac(capteur)
    try:
        epreuve_du_bac(bac)

        # 1) sain : premier passage puis lecture.
        s = "sain"
        d = bac.scenario()
        r, evs = bac.passage(d, M1)
        hb = battement(s + "/1", r, evs, declares)
        if hb:
            f = hb["fields"]
            manq = acq_cles - set(f)
            if manq:
                faute(s, f"champs d'acquisition absents du battement : {sorted(manq)}")
            attendre_sans_refus(s + "/1", hb, evs, "premier_passage")
            egal(s + "/1", f, "acq_sources", 2)
            egal(s + "/1", f, "acq_reads", 1050)
            egal(s + "/1", f, "acq_parsed", 940)
            egal(s + "/1", f, "acq_unparsed", 110)
            egal(s + "/1", f, "acq_pour", 7)
            egal(s + "/1", f, "acq_whitelisted", 92)
            for k in ("reads", "parsed", "unparsed", "pour", "whitelisted"):
                egal(s + "/1", f, f"acq_{k}_delta", -1)
            a = detail_de(f, S_A)
            att = {"source": S_A, "reads": 1000, "parsed": 900, "unparsed": 100, "pour": 7, "whitelisted": 88,
                   "reads_delta": -1, "parsed_delta": -1, "unparsed_delta": -1, "pour_delta": -1,
                   "whitelisted_delta": -1}
            if a != att:
                faute(s + "/1", f"détail par source faux pour {S_A} : {a}, attendu {att}")
        if bac.etat(d) is None:
            faute(s + "/1", "aucun état local posé après un passage publié")
        r, evs = bac.passage(d, M2)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            f = hb["fields"]
            attendre_sans_refus(s + "/2", hb, evs, "lit")
            egal(s + "/2", f, "acq_reads", 1350)
            egal(s + "/2", f, "acq_parsed", 1190)
            egal(s + "/2", f, "acq_unparsed", 160)
            egal(s + "/2", f, "acq_pour", 9)
            egal(s + "/2", f, "acq_whitelisted", 116)
            egal(s + "/2", f, "acq_reads_delta", 300)
            egal(s + "/2", f, "acq_parsed_delta", 250)
            egal(s + "/2", f, "acq_unparsed_delta", 50)
            egal(s + "/2", f, "acq_pour_delta", 2)
            egal(s + "/2", f, "acq_whitelisted_delta", 24)
            egal(s + "/2", f, "acq_counters_reset", False)
            egal(s + "/2", f, "acq_frozen_sources", [S_OLD])
            a = detail_de(f, S_A)
            att = {"source": S_A, "reads": 1300, "parsed": 1150, "unparsed": 150, "pour": 9, "whitelisted": 112,
                   "reads_delta": 300, "parsed_delta": 250, "unparsed_delta": 50, "pour_delta": 2,
                   "whitelisted_delta": 24}
            if a != att:
                faute(s + "/2", f"détail par source faux pour {S_A} : {a}, attendu {att}")
            o = detail_de(f, S_OLD)
            att = {"source": S_OLD, "reads": 50, "parsed": 40, "unparsed": 10, "pour": 0, "whitelisted": 4,
                   "reads_delta": 0, "parsed_delta": 0, "unparsed_delta": 0, "pour_delta": 0,
                   "whitelisted_delta": 0}
            if o != att:
                faute(s + "/2", f"détail par source faux pour {S_OLD} : {o}, attendu {att}")
            if len(f.get("acquisition") or []) != 2:
                faute(s + "/2", f"détail : {len(f.get('acquisition') or [])} entrées, attendu 2")
        if lus_dans_etat(bac.etat(d), S_A) != 1300:
            faute(s + "/2", f"état local non avancé après une lecture publiée : {bac.etat(d)!r}")

        # 2) figé : même lecture, plus une source neuve encore vide (l'état avancé la porterait).
        s = "fige"
        d = bac.scenario()
        bac.passage(d, M1)
        avant = bac.etat(d)
        if avant is None:
            faute(s, "aucun état posé au premier passage : la comparaison ne prouverait rien")
        r, evs = bac.passage(d, M1_NEUVE_VIDE)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "aucune_lecture", "source_absente")
            egal(s, hb["fields"], "acq_reads_delta", 0)
        if bac.etat(d) != avant:
            faute(s, "l'état local a avancé sur un refus de conclure")

        # 3) aucune source, sur un état déjà posé (l'état avancé vaudrait `{}`).
        for nom, m in (("aucune_source/vide", acq({})), ("aucune_source/sans_cle", "{}")):
            d = bac.scenario()
            bac.passage(d, M1)
            avant = bac.etat(d)
            r, evs = bac.passage(d, m)
            hb = battement(nom, r, evs, declares)
            if hb:
                attendre_refus(nom, hb, evs, "aucune_source", "source_absente")
                egal(nom, hb["fields"], "acq_sources", 0)
            if avant is None or bac.etat(d) != avant:
                faute(nom, f"l'état local a avancé (ou n'était pas posé) sur un refus : {bac.etat(d)!r}")
            d = bac.scenario()
            bac.passage(d, m)
            if bac.etat(d) is not None:
                faute(nom + "/premier", "état posé au premier passage d'un refus")

        # 3 bis) lu mais rien analysé : au premier passage, puis sur l'intervalle.
        for nom, m0, m1 in (("aucune_analyse/premier", None, M_NON_ANALYSE1),
                            ("aucune_analyse/intervalle", M_A_ANALYSE, M_A_SANS_ANALYSE),
                            ("aucune_analyse/toujours", M_NON_ANALYSE1, M_NON_ANALYSE2)):
            d = bac.scenario()
            if m0 is not None:
                bac.passage(d, m0)
            avant = bac.etat(d)
            r, evs = bac.passage(d, m1)
            hb = battement(nom, r, evs, declares)
            if hb:
                attendre_refus(nom, hb, evs, "aucune_analyse", "forme_inconnue")
            if bac.etat(d) != avant:
                faute(nom, f"l'état local a avancé sur un refus : {bac.etat(d)!r}")

        # 3 ter) état précédent abîmé : premier passage, et l'état est réparé.
        for nom, contenu in (("etat_abime/vide", ""),
                             ("etat_abime/mauvaise_forme", '{"%s":5}' % S_A),
                             ("etat_abime/compteur_texte", '{"%s":{"reads":"x"}}' % S_A),
                             ("etat_abime/tableau", "[1,2]"),
                             ("etat_abime/pas_du_json", "garbage{")):
            d = bac.scenario()
            with open(os.path.join(d, "etat", "crowdsec-acquisition.json"), "w") as fh:
                fh.write(contenu)
            r, evs = bac.passage(d, M1)
            hb = battement(nom, r, evs, declares)
            if hb:
                attendre_sans_refus(nom, hb, evs, "premier_passage")
                egal(nom, hb["fields"], "acq_reads", 1050)
            if lus_dans_etat(bac.etat(d), S_A) != 1000:
                faute(nom, f"état abîmé non réparé par un passage publié : {bac.etat(d)!r}")

        # 3 quater) cent cinquante sources, dont une seule lit au second passage.
        s = "cent_cinquante_sources"
        d = bac.scenario()
        r, evs = bac.passage(d, beaucoup(150, ()))
        hb = battement(s + "/1", r, evs, declares)
        if hb:
            f = hb["fields"]
            egal(s + "/1", f, "acq_sources", 150)
            egal(s + "/1", f, "acq_reads", 1500)
            egal(s + "/1", f, "acq_parsed", 1050)
            egal(s + "/1", f, "acq_unparsed", 450)
            egal(s + "/1", f, "acq_pour", 150)
            egal(s + "/1", f, "acq_whitelisted", 300)
            if len(f.get("acquisition") or []) != 100:
                faute(s + "/1", f"détail de {len(f.get('acquisition') or [])} entrées, borne attendue 100")
        r, evs = bac.passage(d, beaucoup(150, {0}))
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            f = hb["fields"]
            attendre_sans_refus(s + "/2", hb, evs, "lit")
            egal(s + "/2", f, "acq_sources", 150)
            egal(s + "/2", f, "acq_reads", 1505)
            egal(s + "/2", f, "acq_reads_delta", 5)
            egal(s + "/2", f, "acq_parsed_delta", 4)
            egal(s + "/2", f, "acq_unparsed_delta", 1)
            fz = f.get("acq_frozen_sources") or []
            if len(fz) != 100 or source_p(0) in fz:
                faute(s + "/2", f"acq_frozen_sources : {len(fz)} entrées (borne attendue 100, sans la source qui lit)")
            if len(f.get("acquisition") or []) != 100:
                faute(s + "/2", f"détail de {len(f.get('acquisition') or [])} entrées, borne attendue 100")

        # 3 quinquies) cent cinquante sources, et SEULE la 150e lit — hors du détail borné à 100 :
        # les différences totales la comptent quand même, sinon le moteur passerait pour aveugle.
        s = "cent_cinquante_sources/derniere"
        d = bac.scenario()
        bac.passage(d, beaucoup(150, ()))
        r, evs = bac.passage(d, beaucoup(150, {149}))
        hb = battement(s, r, evs, declares)
        if hb:
            f = hb["fields"]
            attendre_sans_refus(s, hb, evs, "lit")
            egal(s, f, "acq_reads_delta", 5)
            egal(s, f, "acq_parsed_delta", 4)
            egal(s, f, "acq_unparsed_delta", 1)
            fz = f.get("acq_frozen_sources") or []
            if len(fz) != 100 or source_p(149) in fz:
                faute(s, f"acq_frozen_sources : {len(fz)} entrées (borne attendue 100, sans la source qui lit)")

        # 3 septies) P10.32-g — AU PREMIER PASSAGE, cent cinquante sources dont SEULE la 150e a lu : les 149 à zéro
        # sont nommées, BORNÉES à 100, sans celle qui lit (la borne du premier passage, sur sa propre branche).
        s = "premier_passage/cent_cinquante_a_zero"
        d = bac.scenario()
        r, evs = bac.passage(d, acq({source_p(i): ({"reads": 10, "parsed": 7, "unparsed": 3} if i == 149 else {"reads": 0})
                                     for i in range(150)}))
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            fz = hb["fields"].get("acq_frozen_sources") or []
            if len(fz) != 100 or source_p(149) in fz or len(set(fz)) != 100:
                faute(s, f"acq_frozen_sources : {len(fz)} entrées (borne attendue 100, distinctes, sans la source qui lit)")

        # 3 sexies) une source lit sans rien analyser, une autre analyse : `lit`, et la première
        # n'est PAS nommée figée — elle lit ; son parseur cassé se voit dans son détail.
        # 3 sexies a) P10.32-g — AU PREMIER PASSAGE, une source qui n'a lu AUCUNE ligne depuis le démarrage de
        # l'agent, parmi d'autres qui lisent, est nommée (elle était tue jusqu'au passage suivant), sans refus.
        s = "premier_passage/source_a_zero"
        d = bac.scenario()
        r, evs = bac.passage(d, M1_NEUVE_VIDE)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            egal(s, hb["fields"], "acq_frozen_sources", [S_NEW])

        s = "premier_passage/source_a_une_ligne"
        d = bac.scenario()
        r, evs = bac.passage(d, M1_NEUVE_VIDE_ET_UNE_LIGNE)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            egal(s, hb["fields"], "acq_frozen_sources", [S_NEW])

        # 3 sexies b) une source lit sans rien analyser parmi d'autres qui analysent : voir
        # `sources_non_analysees` (jouée sous chaque awk présent), qui remplace le témoin d'avant (« `lit`,
        # sévérité 0, rien de nommé »), INVERSÉ : la source est désormais nommée et la réserve dite.

        # 3 septies) lignes lues, aucune analysée MAIS écartées par liste blanche : elles ont atteint
        # l'analyse, ce n'est pas `aucune_analyse` ; et rien n'atteint les scénarios, ce n'est pas `lit`
        # non plus (`P10.32-k`) : `tout_en_liste_blanche`, un refus qui n'avance pas l'état — deux passages.
        s = "liste_blanche_sans_analyse"
        d = bac.scenario()
        r, evs = bac.passage(d, M_WL1, env_sup=IMMEDIAT)
        hb = battement(s + "/1", r, evs, declares)
        if hb:
            attendre_refus(s + "/1", hb, evs, "tout_en_liste_blanche", "forme_inconnue")
        r, evs = bac.passage(d, M_WL2, env_sup=IMMEDIAT)
        hb = battement(s + "/2", r, evs, declares)
        if hb:
            attendre_refus(s + "/2", hb, evs, "tout_en_liste_blanche", "forme_inconnue")
            egal(s + "/2", hb["fields"], "acq_whitelisted", 200)
        if bac.etat(d) is not None:
            faute(s, f"état posé sur un refus de liste blanche : {bac.etat(d)!r}")

        # 3 octies) état impossible à poser (répertoire d'état sous un FICHIER : `mktemp` échoue, même
        # pour root) : le battement part, la lecture est dite, et l'échec de l'état est AVOUÉ.
        s = "etat_non_inscriptible"
        d = bac.scenario()
        bouchon = os.path.join(d, "bouchon")
        open(bouchon, "w").close()
        r, evs = bac.passage(d, M1, etat=os.path.join(bouchon, "etat"))
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            av = [e for e in evs if e.get("category") == "config"
                  and "etat/acquisition" in ((e.get("fields") or {}).get("detail") or "")]
            if len(av) != 1:
                faute(s, f"{len(av)} aveu(x) d'état d'acquisition non posé, attendu 1")

        # 3 nonies) refus qui se répète sur un état figé : les lignes lues GRANDISSENT d'un passage à
        # l'autre (l'état n'avance pas), la clé de dédoublonnage de l'aveu, elle, ne doit pas changer —
        # sinon la dédup horaire du canal ne tient plus. Seule l'empreinte est comparée (le seau
        # horaire peut tourner entre deux passages).
        s = "aucune_analyse/cle_stable"
        d = bac.scenario()
        bac.passage(d, M_A_ANALYSE)
        cles = []
        for m in (M_A_SANS_ANALYSE, M_A_SANS_ANALYSE_BIS):
            r, evs = bac.passage(d, m)
            hb = battement(s, r, evs, declares)
            av = aveux_acquisition(evs)
            if hb and len(av) == 1:
                cles.append(av[0].get("dedup", "").rsplit("-", 1)[0])
        if len(cles) != 2 or not cles[0] or cles[0] != cles[1]:
            faute(s, f"clé de dédoublonnage de l'aveu instable d'un passage à l'autre : {cles}")

        # 3 decies) la clé stable DISCRIMINE : deux verdicts ou deux causes différents dans la même heure
        # ne prennent pas la même clé — sinon le central, qui garde le premier aveu de l'heure, tairait
        # le second refus.
        s = "aveux_distincts/cle"
        par_refus = {}
        for nom, avant_m, kw in (("aucune_analyse", M_A_ANALYSE, {"metrics": M_A_SANS_ANALYSE}),
                                 ("aucune_lecture", M1, {"metrics": M1}),
                                 ("illisible/echec", M1, {"metrics": M1, "ko": True}),
                                 ("illisible/forme", M1, {"metrics": "level=error msg=boom\n"})):
            d = bac.scenario()
            bac.passage(d, avant_m)
            r, evs = bac.passage(d, **kw)
            av = aveux_acquisition(evs)
            if len(av) == 1:
                par_refus[nom] = av[0].get("dedup", "").rsplit("-", 1)[0]
        if len(par_refus) != 4 or len(set(par_refus.values())) != 4:
            faute(s, f"clés de dédoublonnage non discriminantes entre refus distincts : {par_refus}")

        # 4) illisible : échec de la commande, puis sortie qui n'est pas du JSON.
        for nom, kw, cause in (("illisible/echec", {"metrics": M1, "ko": True}, "source_illisible"),
                               ("illisible/forme", {"metrics": "level=error msg=boom\n"}, "forme_inconnue"),
                               ("illisible/vide", {"metrics": ""}, "forme_inconnue"),
                               ("illisible/compteur", {"metrics": acq({S_A: {"reads": "x"}})}, "forme_inconnue")):
            d = bac.scenario()
            bac.passage(d, M1)
            avant = bac.etat(d)
            r, evs = bac.passage(d, **kw)
            hb = battement(nom, r, evs, declares)
            if hb:
                attendre_refus(nom, hb, evs, "illisible", cause)
                egal(nom, hb["fields"], "acq_reads", -1)
                egal(nom, hb["fields"], "acq_reads_delta", -1)
            if bac.etat(d) != avant:
                faute(nom, "l'état local a avancé sur une lecture illisible")

        # 4 bis) un morceau extrait VIDE alors que le verdict est valide : un faux `jq` ne rend rien sur le seul
        # filtre `.unparsed` (puis `.frozen`), une fois en sortant 0, une fois en ÉCHOUANT (code 1). Le premier
        # jeu prouve la re-validation du morceau, le second le repli de l'extraction : un repli qui poserait une
        # liste vide à la place d'un morceau illisible rendrait `lit` et tairait la liste. Dans les deux cas :
        # `illisible`, `forme_inconnue`, jamais un battement qui porterait `"acq_unparsed_sources":}` (JSON cassé)
        # ni un état avancé.
        # Le pod parti (`.seul_parti`) est lu de même, et une troisième forme lui rend une chaîne JSON hors de la forme
        # d'un nom de pod (code 2 ci-dessous : `"x y"`, code 0) : `illisible` aussi, jamais un nom accepté.
        vrai_jq = shutil.which("jq")
        for filtre, code in ((".unparsed", 0), (".frozen", 0), (".unparsed", 1), (".frozen", 1),
                             (".seul_parti", 0), (".seul_parti", 1), (".seul_parti", 2)):
            nom = {0: "illisible/morceau_vide", 1: "illisible/extraction_en_echec", 2: "illisible/morceau_hors_forme"}[code] + filtre
            d = bac.scenario()
            faux = os.path.join(d, "jq-faux")
            os.mkdir(faux)
            sortie = "printf '\"x y\"\\n'; exit 0" if code == 2 else f"exit {code}"
            with open(os.path.join(faux, "jq"), "w") as fh:
                fh.write("#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = '%s' ] && { %s; }; done\nexec '%s' \"$@\"\n"
                         % (filtre, sortie, vrai_jq))
            os.chmod(os.path.join(faux, "jq"), stat.S_IRWXU)
            bac.passage(d, M1)
            avant = bac.etat(d)
            r, evs = bac.passage(d, M2,
                                 env_sup={"PATH": faux + ":" + bac.bin})
            hb = battement(nom, r, evs, declares)
            if hb:
                attendre_refus(nom, hb, evs, "illisible", "forme_inconnue")
                egal(nom, hb["fields"], "acq_reads", -1)
            if bac.etat(d) != avant:
                faute(nom, "l'état local a avancé sur un morceau illisible")

        # 5) redémarrage de l'agent : compteurs qui diminuent + source neuve.
        s = "redemarrage"
        d = bac.scenario()
        bac.passage(d, M2)
        r, evs = bac.passage(d, M_RESTART)
        hb = battement(s, r, evs, declares)
        if hb:
            f = hb["fields"]
            attendre_sans_refus(s, hb, evs, "lit")
            egal(s, f, "acq_counters_reset", True)
            egal(s, f, "acq_reads_delta", 42)
            egal(s, f, "acq_parsed_delta", 35)
            negatifs = [k for k, v in f.items() if k.endswith("_delta") and isinstance(v, int) and v < 0]
            negatifs += [f"{x.get('source')}.{k}" for x in f.get("acquisition") or []
                         for k, v in x.items() if k.endswith("_delta") and isinstance(v, int) and v < 0]
            if negatifs:
                faute(s, f"différence négative après un redémarrage : {negatifs}")

        # 6) rien lu depuis le démarrage, au premier passage.
        s = "zero_au_premier_passage"
        d = bac.scenario()
        r, evs = bac.passage(d, M_ZERO)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_refus(s, hb, evs, "aucune_lecture", "source_absente")
        if bac.etat(d) is not None:
            faute(s, "état posé au premier passage d'un refus")

        prolongation(bac, declares)

        # 7) cscli sans `metrics show`.
        s = "cscli_ancien"
        d = bac.scenario()
        r, evs = bac.passage(d, M1, sans_show=True)
        hb = battement(s, r, evs, declares)
        if hb:
            attendre_sans_refus(s, hb, evs, "premier_passage")
            egal(s, hb["fields"], "acq_reads", 1050)
    finally:
        bac.nettoyer()

    # Restes de P10.32-g, sous CHAQUE awk présent (gawk, mawk ; un même binaire n'est joué qu'une fois).
    awks, vus = [], set()
    for nom in AWK_EXERCES:
        p = shutil.which(nom)
        if p and os.path.realpath(p) not in vus:
            vus.add(os.path.realpath(p))
            awks.append((nom, p))
    if not awks:
        refus(f"aucun awk parmi {AWK_EXERCES}")
    joues = bac.n - 1
    for nom, p in awks:
        joues += sources_non_analysees(capteur, nom, p, declares)
    print(f"check_crowdsec_sensor_says_what_it_reads : awk joués {[n for n, _ in awks]}")
    joues += pods_et_docker(capteur, declares)
    joues += hote_k3s_commande_et_ordre(capteur, declares)
    joues += delai_forme_ensemble(capteur, declares)
    joues += coupures_et_listes_blanches_par_pod(capteur, declares)
    joues += pod_unique_marque_et_voie_absente(capteur, declares)

    if fautes:
        for x in fautes:
            print(f"::error::{x}")
        print(f"check_crowdsec_sensor_says_what_it_reads : {len(fautes)} faute(s), capteur {os.path.relpath(capteur, RACINE)}")
        return 1
    print(f"check_crowdsec_sensor_says_what_it_reads : tenu — {joues} scénarios joués sur {os.path.relpath(capteur, RACINE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
