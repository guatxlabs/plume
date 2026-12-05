<div align="center">

# 🪶 Plume

[English](README.md) | [Français](README.fr.md)

**Le SOC / XDR souverain, léger comme une plume** — des opérations de sécurité sans la pile lourde.
*Rust · SQLite · un seul petit binaire · tourne dans 2 Go · on‑premise, respectueux du RGPD, zéro dépendance externe.*

**·  open source  ·  par [GuatX](https://github.com/guatxlabs)  ·**

**Licence : [AGPL‑3.0](LICENSE) — 100 % open source**  ·  Modules avancés (ouverts, désactivés par défaut) → [`ADVANCED_MODULES.md`](ADVANCED_MODULES.fr.md)

</div>

<p align="center">
  <img src="docs/img/plume-demo.gif" alt="Plume en direct — tableaux de bord, recherche GXQL, clic sur un événement pour le détailler, puis pipeline à extraction regex" width="90%">
</p>

Plume est la **moitié bleue d'un SOC purple**. Il ingère **logs et métriques**, puis vous offre la **recherche
(GXQL)**, des **tableaux de bord**, un **moteur de détection** (règles · import Sigma · couverture ATT&CK · playbooks
SOAR‑lite), du **threat‑intel** (correspondance IOC/STIX/TAXII à l'ingestion), de l'**alerting basé sur le risque**, des **cases
d'incident** et une **réponse automatisée** — le tout dans **un seul petit binaire** que vous exécutez
sur **Docker**, un **hôte nu (systemd)** ou **Kubernetes/k3s**, dans **2 Go de RAM**.

> ### 🔴🔵 La boucle purple — un SOC qui s'entraîne face à son propre attaquant
> Plume fait équipe avec **[Forge](https://github.com/guatxlabs/forge)**, le moteur red‑team. **Forge lance** un
> engagement autorisé → **Plume détecte et corrèle** chaque action par sa technique ATT&CK → la **matrice de
> couverture** transforme chaque manqué en un angle mort visible à combler. Le **Mode Engagement** natif permet à un
> pentest autorisé de se dérouler à travers le SOC en production **sans reconfiguration** (le mode s'active et se désactive
> à chaud, mode‑off prouvé byte‑identique par les tests), puis
> nettoie automatiquement et produit un rapport signé.
>
> *La boucle attaque → SIEM → validation de détection **existe ailleurs** : [Splunk Attack Range](https://github.com/splunk/attack_range)
> (OSS, Splunk Threat Research Team) l'automatise jusqu'en CI/CD, [MITRE Caldera](https://github.com/mitre/caldera)
> l'outille côté adversaire, et le marché BAS/AEV (Cymulate, SafeBreach, Picus) la vend. Ce que **nous** n'avons trouvé
> chez personne, c'est cette boucle livrée **dans une suite souveraine, auto‑hébergée, dont la moitié bleue tient dans 2 Go** —
> rouge et bleu de la même suite (deux dépôts, [Plume](https://github.com/guatxlabs/plume) et
> [Forge](https://github.com/guatxlabs/forge)), corrélés par technique ATT&CK, sans SaaS ni cluster. Si vous connaissez un contre‑exemple,
> [ouvrez une issue](https://github.com/guatxlabs/plume/issues) : nous corrigerons cette phrase.*

### Pourquoi Plume
- 🪶 **Léger et souverain** — un seul binaire Rust (`axum` + `rusqlite`/SQLite, WAL+FTS5) + une PWA en JavaScript vanilla sans build. **Mesuré : de l'ordre de trois cents Mio de RSS** sur le profil de référence (**près de dix millions d'événements en base, 2 vCPU, plafond 2 Gio, masquage inactif**) ; un `count` sur toute cette base rend en quelques secondes sous ce plafond. Le plafond de 2 Gio est **appliqué à l'exécution, pas vérifié par la CI** — mesurez votre propre empreinte. Pas de cloud américain, pas de cluster à opérer.
- 🧩 **Bring‑your‑own‑vendor** — *rien de spécifique à un éditeur n'est codé en dur.* Branchez **n'importe quelle** source : un **DSL de parsing** déclaratif (config.d, sans rebuild), un endpoint **compatible Splunk‑HEC** (pointez vos forwarders existants vers Plume), un **connecteur `http_pull` générique** (n'importe quelle API REST — CrowdStrike/SentinelOne/Defender par simple configuration), ou des flux **TAXII 2.1**. *Objectif de conception : ne pas vous faire perdre de capacité en migrant. Ce n'est pas une garantie mesurée — aucune matrice comparative n'existe dans `docs/` ; si une capacité vous manque, [ouvrez une issue](https://github.com/guatxlabs/plume/issues).*
- 🛡️ **Une détection qui grandit avec vous** — l'**import Sigma** (unitaire et en masse) projette le jeu de règles communautaire sur la **matrice de couverture ATT&CK** ; le **threat‑intel** enrichit à l'ingestion ; l'**alerting basé sur le risque** score les entités pour réduire la fatigue d'alertes. Normalisé CIM, pour que les règles se composent par *catégorie*, jamais par éditeur.
- 🔐 **Sécurisé et auditable par défaut** — argon2id + RBAC **fail‑closed** (une route non listée est refusée, pas autorisée), tokens d'agent liés à l'hôte, requêtes validées en lecture seule, un **ledger en chaîne de hachage** vérifiable (`plume-daemon verify`), conteneur durci (non‑root, rootfs en lecture seule, capabilities supprimées) et une **NetworkPolicy d'egress default‑deny** livrée dans [`deploy/k3s.yaml`](deploy/k3s.yaml). **Aucun secret dans le dépôt** — un code ouvert est une *fonctionnalité*, pas un risque.
  *Deux réserves explicites, parce qu'un défaut annoncé vaut mieux qu'un défaut découvert :* le **chiffrement at‑rest SQLCipher** (par tenant en mode MSSP) est **actif sur une base NEUVE** — sans clé fournie, le démon en engendre une (`0600`, à côté de la base) au premier démarrage : elle protège du vol du disque, pas d'une machine compromise, et la perdre fait perdre la base ; une base mise en service **avant** cette règle et restée en clair **n'est jamais convertie** par un démarrage ([`docs/CHIFFREMENT-COMPRESSION.md`](docs/CHIFFREMENT-COMPRESSION.fr.md)) ; et la NetworkPolicy n'a d'effet que si votre CNI les applique (flannel seul ne le fait pas — [vérifiez‑le](deploy/k3s.yaml), ne le supposez pas).
- 🌍 **Interface bilingue** (FR / EN) + tous les fuseaux horaires IANA.

**Architecture** — *Central* : un seul binaire Rust qui ingère, stocke et sert l'API + la PWA sur `:7000`.
*Agents* : des collecteurs `sh` + `systemd` sans dépendances (plugins, désactivés par défaut) qui poussent vers le central
(`POST /api/ingest`, token bearer) ; un agent endpoint multi‑OS (Linux aujourd'hui, Windows/macOS en cours).
Le central est aussi son propre agent. Documentation approfondie : [`ARCHITECTURE.md`](ARCHITECTURE.fr.md) ·
**[index de la documentation](docs/README.fr.md)** (chaque document y porte son état : livré / opt-in /
conception) — dont [SDK](docs/SDK.fr.md) · [CIM](docs/CIM.fr.md) · [DSL de parsing](docs/PARSER-DSL.fr.md) ·
[Importeur Sigma](docs/SIGMA-IMPORTER.fr.md) · [reprise après sinistre](docs/DR-plume-restore.fr.md).

**Pour s'en servir**, des pages écrites pour l'exploitant plutôt que pour le contributeur :
**[installer sans ouvrir de brèche, pas à pas](docs/INSTALLER-SANS-OUVRIR-DE-BRECHE.fr.md)** ·
[le même geste dans les trois modes](docs/TROIS-MODES.fr.md) ·
[la console, onglet par onglet](docs/CONSOLE.fr.md) ·
[le langage de recherche GXQL](docs/GXQL.fr.md) ·
[les agents et leur protocole](docs/AGENTS-PROTOCOLE.fr.md) ·
[chiffrement et compression, tels qu'ils sont](docs/CHIFFREMENT-COMPRESSION.fr.md).

## Au menu
| Domaine | Capacité |
|---|---|
| **Recherche** | GXQL (*GuatX Query Language*, **anciennement « SOQL »** — même langage, même syntaxe, seul le nom change) — un langage à pipes façon SPL compilé en SQL **lecture seule, à l'épreuve des injections** : colonnes en liste blanche, identifiants contraints en forme, **littéraux échappés** (le chemin GXQL n'utilise pas de paramètres liés — ils sont sur `/api/search`), une seule instruction préparée, budget temps. Grammaire complète, bornes et **ce que le langage n'accepte pas** : **[`docs/GXQL.md`](docs/GXQL.fr.md)**. Aucune requête, aucun panneau, aucune règle n'est à réécrire ; les identifiants techniques (route `/api/soql/*`, clé JSON `soql`, colonne `is_soql`, module Rust `guatx_core::soql`) restent en `soql`. |
| **Détection** | Règles + playbooks SOAR‑lite · **import Sigma** (unitaire et en masse, avec delta de couverture ATT&CK) · **matrice de couverture ATT&CK** (**14 tactiques × 183 techniques** curées — le catalogue `guatx_core::attack::CATALOG`, angles morts mis en évidence). |
| **Threat‑intel** | Base d'IOC · import **STIX 2.1** · **correspondance à l'ingestion** (`ti_match`, enrichir sans supprimer) · connecteur de flux **TAXII 2.1** · appartenance basée sur des filtres de Bloom pour le passage à l'échelle. |
| **Risque (RBA)** | Scoring de risque par entité (modèle Splunk‑ES) · alerting sur incident de risque (cumul / tactiques distinctes / vélocité) · une seule alerte dédupliquée par entité. |
| **Ingestion** | Agents (sh/systemd) · endpoint compatible fil **Splunk HEC** · connecteur **`http_pull` générique** (bring‑your‑own‑vendor) · parser syslog + Fortinet · DSL de parsing déclaratif. |
| **Réponse** | **Vocabulaire d'actions fermé et à l'épreuve des injections** (ban_ip / unban_ip / kill_pid / stop_service) avec **exécuteurs par plateforme** (nft/fail2ban/netsh/pfctl/appliance) — dry‑run + approbation + liste blanche + ledger. |
| **Cases** | Cases d'incident, triage à l'échelle, export. |
| **Multi‑tenant** | Mode MSSP optionnel — chiffrement **SQLCipher par tenant**, groupes RBAC → tenant/rôle, super‑admin audité. *(Désactivé par défaut — le mono‑tenant est identique au bit près.)* |
| **Purple** | **Mode Engagement** (pentest autorisé à travers le SOC en production, sans angle mort, auto‑nettoyage, rapport signé) — la jonction avec [Forge](https://github.com/guatxlabs/forge). |

## Captures d'écran

**La boucle, en quatre images** — un tableau de bord pose la question, une requête y répond, un clic descend
à l'événement, un pipeline regex transforme la réponse en agrégat. Données 100 % synthétiques (instance de
démo, adresses RFC 5737).

<table>
<tr>
<td width="50%"><a href="docs/img/30-dashboards-live.png"><img src="docs/img/30-dashboards-live.png" alt="Tableaux de bord"></a><br><sub><b>Tableaux de bord vivants</b> — et <b>chaque panneau affiche la requête qui le produit</b> : un graphique n'est jamais une boîte noire</sub></td>
<td width="50%"><a href="docs/img/31-recherche-gxql-resultats.png"><img src="docs/img/31-recherche-gxql-resultats.png" alt="Recherche GXQL et résultats"></a><br><sub><b>Recherche GXQL → résultats</b> — validation live, <b>88 lignes en 0,66 ms serveur</b>, histogramme temporel et facettes de champs (source, hôte, sévérité, IP) ; export CSV/JSON/PDF</sub></td>
</tr>
<tr>
<td><a href="docs/img/32-evenement-detaille.png"><img src="docs/img/32-evenement-detaille.png" alt="Événement détaillé"></a><br><sub><b>Un clic sur un résultat</b> déplie l'événement entier — tous les champs, y compris le décompte de ceux qui sont vides</sub></td>
<td><a href="docs/img/33-regex-rex-agregat.png"><img src="docs/img/33-regex-rex-agregat.png" alt="Pipeline regex"></a><br><sub><b>Pipeline à extraction regex</b> — <code>rex</code> nomme des groupes dans le message, puis <code>stats</code>/<code>sort</code> agrègent : les IP attaquantes sortent classées</sub></td>
</tr>
</table>

<table>
<tr>
<td width="50%"><a href="docs/img/06-dashboard-light.png"><img src="docs/img/06-dashboard-light.png" alt="Overview"></a><br><sub><b>Vue d'ensemble</b> — firewall, contrôles, hôtes et fraîcheur des sources</sub></td>
<td width="50%"><a href="docs/img/03-explore-gxql.png"><img src="docs/img/03-explore-gxql.png" alt="GXQL"></a><br><sub><b>Explore / GXQL</b> — recherche façon SPL compilée en SQL sûr, en lecture seule</sub></td>
</tr>
<tr>
<td><a href="docs/img/08-case-detail.png"><img src="docs/img/08-case-detail.png" alt="Case"></a><br><sub><b>Cases d'incident</b> — timeline, événements/alertes liés, SLA</sub></td>
<td><a href="docs/img/04-attack-matrix.png"><img src="docs/img/04-attack-matrix.png" alt="ATT&CK"></a><br><sub><b>Couverture ATT&CK</b> — chaque manqué devient un angle mort visible</sub></td>
</tr>
<tr>
<td><a href="docs/img/10-inventaire-sources.png"><img src="docs/img/10-inventaire-sources.png" alt="Sources"></a><br><sub><b>Inventaire des sources</b> — flux déclarés, attendu vs réel, fraîcheur</sub></td>
<td><a href="docs/img/21-admin-audit.png"><img src="docs/img/21-admin-audit.png" alt="Audit"></a><br><sub><b>Administration</b> — ledger d'audit en chaîne de hachage, vérifiable</sub></td>
</tr>
</table>

## Installation

Le mot de passe admin n'est **jamais** stocké en clair : vous fournissez son **hash argon2id** via
`PLUME_PASS_HASH` (généré par la commande `hashpw`). En son absence, le central démarre en **mode SETUP**
(un token d'installation à usage unique affiché dans les logs → assistant web).

> **Installer chez soi sans rien exposer** : ce qui est ouvert par défaut dans chaque mode, le TLS,
> l'authentification, où vit chaque jeton, ce que chaque capteur fait entrer dans le SIEM et comment
> prouver qu'il remonte — [`docs/INSTALLER-SANS-OUVRIR-DE-BRECHE.md`](docs/INSTALLER-SANS-OUVRIR-DE-BRECHE.fr.md).

> ### ⚠️ À lire avant de choisir un mode : rien n'est encore pré‑construit
> **Aucune image de conteneur et aucun binaire ne sont publiés à ce jour** (pas de `ghcr.io/...`, pas
> d'artefact de release). Les trois modes **compilent le daemon depuis les sources**. Concrètement :
> - **Docker** ne demande **pas** de toolchain Rust sur votre machine : le `Dockerfile` compile dans un
>   stage `rust:1-bookworm`. Docker (avec BuildKit) suffit.
> - **Hôte nu** et **k3s** demandent, eux, **un Rust stable installé** (`cargo`) : le premier pour
>   produire le binaire, le second pour produire l'image à importer.
> - Le build tire crates.io **et** la git‑dep `guatxlabs/core`, à l'étiquette **épinglée dans
>   [`daemon/Cargo.toml`](daemon/Cargo.toml)** (`grep guatx-core daemon/Cargo.toml` — la citer ici la
>   ferait vieillir, et c'est déjà arrivé) → **un accès réseau est requis**
>   au premier build. *Durée et pic mémoire du build : non mesurés sur cette machine ; le `Dockerfile`
>   borne `CARGO_BUILD_JOBS=2` pour éviter l'OOM sur une petite machine.*
>
> Publier une image et des binaires signés est le **prérequis n°1** pour un démarrage « sans toolchain » ;
> c'est un manque assumé et connu, pas un oubli.

### A. Docker (le plus simple)
Depuis la racine de ce dépôt (le contexte de build est le dépôt lui‑même ; `guatx-core` est résolu
via une git‑dep publique, aucun crate sibling requis) :
```sh
cp .env.example .env
docker compose build soc                             # 1er coup : long (compile le daemon), réseau requis
# le hash s'écrit dans .env ENTRE APOSTROPHES SIMPLES — la ligne ci-dessous s'en charge :
docker compose run --rm -T soc hashpw 'my-password' | grep -a '^[$]argon2id[$]' | sed "s/.*/PLUME_PASS_HASH='&'/" >> .env
tail -n 1 .env                                       # DOIT afficher PLUME_PASS_HASH='$argon2id$…'
docker compose up -d --build                         # -> http://soc.localhost:7000
```

> ### ⚠️ Le hash se colle **entre apostrophes simples**, et la construction se fait **à part**
> **Construisez d'abord.** Aucune image n'est publiée : sur un clone neuf, `run` **construit**, et
> BuildKit écrit son journal sur la **sortie standard** — donc dans le tube, donc dans `.env`.
> *Mesuré au banc le 2026‑08‑29 :* une cinquantaine de lignes parasites, dont une qui recopie une
> ligne du `Dockerfile` portant des apostrophes ; `.env` devient **illisible** et Compose refuse
> alors **toutes** ses sous‑commandes, `down` compris — on ne peut même plus nettoyer. `build`
> d'abord laisse ce journal à l'écran, où il se lit.
>
> **Le `grep` est la seconde ceinture**, et sa forme est dérivée de ce qu'on veut : un hash argon2id
> commence par `$argon2id$`, une ligne de journal jamais (BuildKit préfixe les siennes par `#<n>`).
> Si la construction échoue, **rien** ne passe le filtre : `.env` reste intact et le **mode SETUP**
> s'arme — bruyant, plutôt qu'un hash silencieusement faux. *`tail -n 1` ne suffirait pas :* sur une
> construction échouée, la dernière ligne est un séparateur BuildKit, qui deviendrait le hash.
>
> **La ligne ajoutée gagne.** Elle arrive **après** la ligne `PLUME_PASS_HASH=` vide héritée de
> `.env.example`, et dans un `.env` **c'est la dernière écrite qui gagne** *(mesuré)*. Si vous
> préférez copier‑coller à la main, **remplacez** cette ligne vide — ou écrivez la vôtre **plus
> bas** — et donnez‑lui **exactement** cette forme, apostrophes comprises :
> ```
> PLUME_PASS_HASH='$argon2id$v=19$m=19456,t=2,p=1$<sel>$<empreinte>'
> ```
> **Pourquoi.** Un hash argon2id porte **cinq `$`**, et Compose les lit dans `.env` comme des
> ouvertures de **variable** : `$argon2id`, `$v`, `$m`, puis le sel et l'empreinte quand ils
> commencent par une lettre. Chacun est remplacé par une chaîne vide — Compose l'annonce en
> `… variable is not set`, un avertissement qu'on lit rarement — et **ce qui atteint le conteneur
> n'est plus le hash**. La forme **nue** et la forme entre **guillemets doubles** donnent le *même*
> résultat amputé ; seules les **apostrophes simples** (qui coupent l'interpolation) ou des `$`
> **doublés** passent la valeur intacte.
>
> **La règle vaut pour toute valeur de `.env`**, et la plus coûteuse n'est pas le hash : c'est
> **`PLUME_DB_KEY`**. *Mesuré au banc le 2026‑08‑29 :* une passphrase `Correct$Horse$Battery9`
> écrite nue atteint le conteneur comme `Correct`, et `$secret$phrase` l'atteint **vide** — donc
> « aucune clé », donc une base neuve qui **naît sous une clé engendrée** que personne n'a choisie,
> pendant que la passphrase mise à l'abri n'ouvre rien. Un hash amputé se répare ; cela, non.
>
> **Le `-T`, dit exactement.** *Mesuré au banc le 2026‑08‑29 sur Compose 5.5.0 :* l'allocation d'un
> terminal suit la **sortie** — un tube n'en alloue pas, et la valeur se termine par un saut de
> ligne seul, avec ou sans `-T`. Quand un terminal **est** alloué (sortie à l'écran), la ligne se
> termine bien par un **retour chariot**, qui entrerait dans la valeur si elle était capturée
> autrement. `-T` rend donc cette absence **explicite** au lieu de la faire dépendre d'une détection
> qui n'est pas un contrat.
>
> **Ce qui arrive alors n'est pas une valeur vide — c'est pire.** *Mesuré le 2026‑08‑29 sur des hash
> produits par `hashpw` lui‑même :* la valeur reçue est **partielle**, jamais vide, jamais intacte, et
> sa longueur varie avec le sel. Le **mode SETUP** n'est donc **pas** armé (il exige une valeur *vide*) :
> le daemon démarre avec un hash qui ne peut vérifier aucun mot de passe et **personne n'entre** — ni
> par mot de passe, ni par l'assistant, sans bannière ni ligne rouge. Ce n'est pas une installation
> ouverte, c'est un **verrouillage muet** ; le remède est de réécrire `.env` avec les apostrophes.
> *Ce piège est propre à Compose : en k3s le hash va dans un `Secret`, que `kubectl` n'interpole pas.*

> ### ⚠️ Le conteneur est **borné** — et l'adoption du plafond se mesure avant
> Le `docker-compose.yml` pose désormais les quatre bornes du mode conteneur (mémoire,
> mémoire+échange, processeur, processus) plus la **taille du `/tmp`** — un tmpfs sans taille est de
> la RAM comptée au même cgroup, donc un contournement des trois premières. Les cinq se règlent par
> `.env` (`PLUME_MEM_LIMIT`, `PLUME_CPUS`, `PLUME_PIDS_LIMIT`, `PLUME_TMP_SIZE`) : personne n'a à
> éditer un fichier suivi pour changer un chiffre. **Sur un déploiement déjà en service**, relevez
> d'abord, plusieurs fois et sous charge, la part que rien ne récupère quand l'échange est à zéro —
> `docker compose exec soc sh -c 'grep "^anon " /sys/fs/cgroup/memory.stat'` — et montez
> `PLUME_MEM_LIMIT` si elle approche le plafond : le dépassement n'est pas une lenteur, c'est un
> OOM‑kill que `restart: unless-stopped` transforme en boucle.

Le `docker-compose.yml` livré **arme** les ops natives du binaire : planificateur de sauvegarde
toutes les 6 h vers `/data/backups` (rétention des 24 plus récents) + **auto‑vacuum quotidien**, sans
sidecar ni cron hôte. Réglez‑les — ou coupez‑les avec `PLUME_BACKUP_INTERVAL=0` — via `.env`.

> ⚠️ **La sauvegarde compressée exige une clé de base — et l'âge de la base décide si elle en a une.**
> *Établi par lecture de l'arbre suivi le 2026‑08‑30 :* le chemin compressé **exige une passphrase**, qui est la
> clé SQLCipher ; l'ordonnanceur natif comme `plume-daemon backup --compress` la résolvent par
> `db_key()`, dont la troisième provenance est la clé **auto‑engendrée** de `P9.6-a`. **Sur une
> installation faite aujourd'hui — volume Docker ou PVC vierge — cette clé naît au premier démarrage
> et les cycles publient**, sans que vous ayez rien à poser. **Mais une base mise en service AVANT
> `P9.6-a` (2026‑08‑25) et restée en clair n'en reçoit jamais** : un démarrage n'engendre de clé que
> pour une base neuve, et son ordonnanceur échoue à chaque passage — journal `[backup-sched]` plus un
> signal de posture non purgeable. Pour celle‑là, posez une clé explicite ou convertissez‑la. Le mode
> hôte est hors du sujet : son timer appelle la sous‑commande **sans** `--compress`, donc
> `VACUUM INTO`, qui n'exige aucune clé — il produit une copie `.db`, pas une archive. Dans tous les
> cas, **prouvez‑le** avec `plume-daemon backup-verify` : un répertoire de destination vide est un
> échec, pas un silence. Les trois cas, et les commandes de vérification :
> [`docs/CHIFFREMENT-COMPRESSION.md`](docs/CHIFFREMENT-COMPRESSION.fr.md#34-la-précondition-du-chemin-compressé--une-clé-de-base-et-doù-elle-vient).

> 🪶 **Démo (peuplée, sans agents)** — ajoutez `PLUME_DEMO=1` : des événements/métriques/alertes d'exemple sur 24 h pour voir Plume *vivant* immédiatement. *(Désactivé hors démo.)*

### B. Hôte nu (systemd) — mode de première classe, sans Docker
```sh
cd daemon && cargo build --release && cd ..          # binaire unique (Rust stable) — build NU : cf. juste dessous
sudo bash bootstrap.sh                               # central: daemon + units, :7000 (idempotent)
```

> **En conteneur ou en cluster, ce geste n'a pas cette forme** (le central est une image, reconstruite puis remplacée) : voir [docs/TROIS-MODES.md §1](docs/TROIS-MODES.fr.md) et [docs/TROIS-MODES.md §3.9](docs/TROIS-MODES.fr.md).
**Ce que cette ligne de compilation ne prend pas.** `cargo build --release` **sans `--features`** est le
défaut assumé du mode hôte, et il laisse de côté les **deux** capacités optionnelles que l'image
conteneur, elle, compile (`ARG PLUME_FEATURES=ldap,cold_tier`, cf. [`Dockerfile`](Dockerfile)) :
le **tier froid colonnaire** (`cold_tier`) — sans lui `PLUME_COLD_TIER` est **sans effet** et des
fichiers‑jour Parquet écrits par un autre binaire lui sont **invisibles** — et le **bind LDAP/AD natif**
(`ldap`) — sans lui `POST /api/auth/ldap` répond **501**. Les prendre :
`cargo build --release --features cold_tier,ldap`. Les deux formes sont légitimes ; ce que le binaire
**réellement posé** porte n'est pas à deviner — `bootstrap.sh` l'**interroge** en fin de course et
l'imprime (verdict `>> Capacités optionnelles`), et **refuse de conclure** plutôt que d'annoncer une
capacité qu'il n'a pas prouvée.

`bootstrap.sh` **refuse de continuer** si `daemon/target/release/plume-daemon` est absent : compilez d'abord.
Il installe le daemon, les collecteurs et leurs units/timers — dont **`plume-backup.timer` (quotidien,
04:00)**, qui appelle `plume-daemon backup` (copie compacte `VACUUM INTO`, rotation à 7). *Ce chemin hôte
diffère de celui du mode Docker/k3s* : le timer produit une copie `.db` non compressée, le scheduler
in‑daemon produit une archive `age(zstd(...))` — voir [`docs/DR-plume-restore.md`](docs/DR-plume-restore.fr.md).
Pour aligner l'hôte sur le scheduler natif, posez `PLUME_BACKUP_INTERVAL` dans `/etc/plume/soc.conf` et
désactivez le timer (`systemctl disable --now plume-backup.timer`). **Tous** les réglages `PLUME_BACKUP_*`
— dont le destinataire d'escrow `PLUME_BACKUP_AGE_RECIPIENT` et le fail-closed
`PLUME_BACKUP_REQUIRE_ASYMMETRIC` — se lisent depuis ce même fichier (précédence `env > soc.conf > défaut`,
identique dans les trois modes de déploiement). *Ce n'était pas vrai avant le 2026-08-09 : ces deux-là
étaient lues dans l'environnement seul, donc ignorées en silence sur un hôte — cf. P8.7-a dans
[`docs/ROADMAP.md`](docs/ROADMAP.md).*

Enrôlez une autre machine comme agent qui pousse vers le central :
```sh
sudo env PLUME_CONFIG=/etc/plume/soc.conf /usr/local/bin/plume-daemon token agent-$(hostname) $(hostname)   # on the central — 2e arg = l'hôte LIÉ
# (PLUME_CONFIG : sudo ne transmet pas celui de l'unité ; sans lui, le jeton part dans /var/lib/plume/db/plume.db et l'agent est refusé)
# (un forwarder multi-hôtes se déclare : `plume-daemon token <nom> --relais` ; la forme à 2 arguments est refusée)
# (après le PREMIER démarrage du démon : lancée avant, la sous-commande fait naître la base EN CLAIR — docs/INSTALLER-SANS-OUVRIR-DE-BRECHE.md §1.1)
# on the agent — le token passe par STDIN, JAMAIS par la ligne de commande (voir l'avertissement) :
umask 077
printf 'PLUME_CENTRAL=%s\nPLUME_TOKEN=%s\n' 'https://central:7000' '<token>' \
  | sudo tee /etc/plume/plume.conf >/dev/null
sudo chmod 0600 /etc/plume/plume.conf   # root seul : aucun processus `soc` ne lit ce jeton (P10.32-j)
sudo bash bootstrap-agent.sh          # conf déjà présente -> conservée telle quelle
```

> **En conteneur ou en cluster, ce geste n'a pas cette forme** (le jeton et les réglages se posent dans l'`env:` du déploiement, pas par un installateur) : voir [docs/TROIS-MODES.md §3.5](docs/TROIS-MODES.fr.md) et [docs/TROIS-MODES.md §3.2](docs/TROIS-MODES.fr.md).

> ### ⚠️ Ne passez JAMAIS le token sur la ligne de commande
> La forme `sudo env PLUME_TOKEN='<token>' bash bootstrap-agent.sh` **fuite le token dans le SOC
> lui‑même**. `sudo` journalise sa ligne de commande complète (`COMMAND=…`) ; le collecteur `journal`
> expédie ces entrées vers `/api/ingest/journal`, et le daemon les stocke **en clair** dans
> `event.message` **et** `event.fields.command`. *Mesuré le 2026‑08‑01 sur Ubuntu 24.04.4 amd64 : la
> commande d'enrôlement documentée jusqu'ici produisait 6 events contenant le token en clair ; la
> variante `tee` ci‑dessus en produit 0, agent fonctionnel à l'identique.* Tout **viewer** du SOC peut
> alors lire le token (`search source=sudo`) et s'en servir pour injecter des events, usurper un hôte
> via HEC/OTLP, ou réclamer une action de réponse non assignée.
> Le collecteur `journal` remonte jusqu'à **15 min en arrière** à son premier run : l'activer *après*
> l'enrôlement ne protège pas. Si la fuite a déjà eu lieu : **révoquez et recréez le token**, puis
> purgez les events concernés.

### C. Kubernetes / k3s
**[`deploy/k3s.yaml`](deploy/k3s.yaml)** est complet et applicable tel quel : **Namespace + Secret + PVC +
Deployment + Service + Ingress + NetworkPolicy** (egress *default‑deny*, DNS seul autorisé) — avec le
backup natif activé. Remplacez les valeurs à compléter (`PLUME_PASS_HASH`, et `soc.tondomaine.tld` **aux
deux endroits** : `PLUME_HOST` et l'Ingress — un écart déclenche la garde anti‑DNS‑rebinding → 421),
construisez et importez l'image (multi‑stage `debian‑slim`, non‑root ; aucun registre requis), puis :
```sh
docker build -t soc:latest .
docker save soc:latest | sudo k3s ctr images import -
kubectl apply -f deploy/k3s.yaml
```
L'Ingress est livré **en TLS seul** : il ne répond que sur l'entrée `websecure` de Traefik, avec le
certificat du `Secret` `soc-tls` à créer (`kubectl -n soc create secret tls soc-tls --cert=… --key=…`, ou
cert-manager) ; tant qu'il manque, Traefik présente son certificat auto-signé. Un autre contrôleur
d'Ingress ignore ces annotations : sa redirection HTTP → HTTPS est alors à poser.
Le PVC est à **1Gi**, une valeur de démarrage — dimensionnez‑le sur votre rétention réelle.

### Chiffrement de la base (at‑rest) — une base neuve naît chiffrée, une base existante n'est jamais convertie
**Une base NEUVE naît chiffrée** : sans clé fournie, le démon engendre la sienne au premier démarrage
(`0600`, à `PLUME_DB_KEY_AUTO_PATH`, sinon `<PLUME_DB>.key`) et le dit. **Mettez-la à l'abri hors de la
machine**, puis posez `PLUME_DB_KEY_ESCROWED=1`. Pour apporter votre propre clé, posez-la **avant le
premier démarrage** : `PLUME_DB_KEY_FILE=/chemin/vers/la/cle` (préféré — un fichier monté en lecture
seule, **fail‑closed** s'il est absent) ou `PLUME_DB_KEY=<passphrase>` (lisible via `/proc/<pid>/environ`).
**Une base EXISTANTE n'est jamais convertie par un démarrage** : une clé posée sur une base en clair fait
**refuser** le démarrage, qui nomme le geste explicite et irréversible `plume-daemon chiffrer-au-repos`
([`docs/CHIFFREMENT-COMPRESSION.md`](docs/CHIFFREMENT-COMPRESSION.fr.md)).
Les deux se posent indifféremment **dans l'environnement ou dans le fichier de configuration**
(`/etc/plume/soc.conf` sur un hôte, 0640 — c'est même l'endroit le plus discret : le fichier n'est pas
lisible via `/proc/<pid>/environ`) ; l'environnement gagne s'il porte la même clé. *Avant le 2026‑08‑09
(P8.7‑b) une clé écrite dans le fichier ne chiffrait que le tier froid et laissait la base chaude en
clair, sans le dire ; si vous êtes dans ce cas, le démon l'annonce au démarrage, puis **refuse de
démarrer** sur cette base en clair jusqu'au geste `chiffrer-au-repos` — ou jusqu'au retrait de la clé, qui
rend l'état d'avant.*
**Perte de la clé = perte de la base** : conservez‑la hors de la machine.

### Désinstallation — les trois modes

`uninstall.sh` couvre les **trois** modes d'installation ci‑dessus. Il désigne le mode par `--mode`
et **refuse de le deviner** : sans `--mode` il sonde les trois et n'agit que si **un seul** porte des
traces ; zéro trace, ou deux modes à la fois, il le dit et s'arrête sans rien toucher.

```sh
bash uninstall.sh --dry-run                       # inventaire des trois modes, sans root, sans rien modifier
sudo bash uninstall.sh --mode host                # binaire + collecteurs + units + config ; GARDE /var/lib/plume
sudo bash uninstall.sh --mode host --purge        # + base, spool, sauvegardes, clé du ledger, utilisateur `soc`
sudo bash uninstall.sh --mode docker              # conteneurs + réseau du projet compose ; GARDE le volume
sudo bash uninstall.sh --mode docker --purge      # + volume nommé + image `soc:latest`
bash uninstall.sh --mode k3s                      # IMPRIME le plan dérivé de deploy/k3s.yaml, ne touche à rien
bash uninstall.sh --mode k3s --apply              # exécute ; GARDE le PVC et le Namespace
bash uninstall.sh --mode k3s --apply --purge      # + PVC + Namespace (destructif)
```

**Trois propriétés, et ce qu'elles coûtent.**

- **Le geste par défaut ne détruit rien d'irréversible.** Il retire le logiciel et laisse les
  données. `--purge` **énumère ce qu'il va détruire avant de le faire** — chaque chemin avec sa
  taille, le volume, le PVC, l'utilisateur système — puis demande confirmation.
- **Il rend compte de ce qu'il n'a pas pu retirer**, et le **code de sortie devient 3**. Ce que le
  mode hôte laisse aujourd'hui derrière lui, et qu'il nomme : le répertoire de drop‑in
  `/etc/systemd/system/plume-<x>.service.d/` s'il contient un fichier qui n'est pas de plume ; la
  ligne `soc.localhost` ajoutée à `/etc/hosts` par `bootstrap.sh` (**il n'édite jamais ce fichier
  partagé** — il donne la commande) ; les règles auditd déjà chargées dans le noyau si `augenrules`
  est absent ; un `plume-daemon` encore vivant. En k3s : une ressource refusée par RBAC, un
  namespace bloqué par un *finalizer*, un `PersistentVolume` resté `Released`.
- **Le mode k3s dit quoi faire plutôt que de le faire.** Il imprime le contexte kubectl visé, le
  plan **dérivé de `deploy/k3s.yaml`** (donc juste même si le manifeste change), et la **politique de
  récupération** du volume lue dans le cluster — `Delete` détruit les octets avec le PVC, `Retain`
  les laisse et abandonne un PV `Released`. Il n'exécute qu'avec `--apply`. Le plan reste imprimable
  **sans cluster joignable**, et il dit alors qu'il n'a pas consulté le cluster.

Codes de sortie : `0` terminé sans reste connu · `1` usage, droits, ou confirmation impossible ·
`2` mode non déterminable, **rien n'a été fait** · `3` terminé, **des restes subsistent** et ils
sont nommés.

> **Limites, dites plutôt que tues.** `uninstall.sh` ne connaît que les installations faites par
> `bootstrap.sh`, `bootstrap-agent.sh`, `docker-compose.yml` et `deploy/k3s.yaml` : un déploiement
> monté à la main lui est invisible. En mode docker il retrouve les ressources par le **nom de
> projet compose**, que compose dérive du **répertoire** de lancement — si vous avez lancé
> d'ailleurs, redonnez‑le avec `--project <nom>`. Un outil absent (`docker`, `kubectl`) n'est jamais
> lu comme « il n'y a rien » : c'est un **sondage impossible**, et il est rapporté comme tel.
> `--purge` sans terminal **et** sans `--yes` **refuse et sort en 1** au lieu de rendre 0 en
> n'ayant rien fait, ce qui était le comportement précédent.

## Ajouter vos sources et collecteurs

Plume ingère **n'importe quelle source** sans rebuild ni intervention de notre part — trois leviers, du plus simple au plus fin.

**1. Une nouvelle source, sans code (« scripted input »).** Le collecteur générique `custom.sh` lit
`/etc/plume/inputs.d/<nom>.input` (`KEY=value`), exécute la commande et transforme chaque ligne de sa
sortie en événement `source=<SOURCE>`.

#### De bout en bout, sans rien supposer de connu

Cinq gestes. Aucun n'est facultatif, et le cinquième est celui qu'on oublie : **prouver que les
événements arrivent**.

**① Installer le collecteur générique.** Il n'est **pas** installé par défaut : `bootstrap-agent.sh`
n'installe et n'arme d'office que `resources integrity ship`. Pour tout autre capteur, c'est la « règle d'or » du
projet — on installe sans activer, l'opérateur décide.

```sh
sudo env PLUME_EXTRA_COLLECTORS="custom" bash bootstrap-agent.sh   # /etc/plume/plume.conf déjà posé (§ B) : il est relu
```

Le jeton et le central ne passent **pas** par cette ligne : `sudo` la journalise en entier, et le capteur
`journal` la ferait entrer dans le SIEM (cf. l'avertissement plus haut). Sur une première installation,
écrivez d'abord `/etc/plume/plume.conf` par `tee`, comme en [B](#b-hôte-nu-systemd--mode-de-première-classe-sans-docker).

> **En conteneur ou en cluster, ce geste n'a pas cette forme** (une source de collecte s'ajoute autrement, ou n'existe pas dans ce mode) : voir [docs/TROIS-MODES.md §3.3](docs/TROIS-MODES.fr.md).

**② Créer le répertoire d'entrées.** **Aucun script ne le crée** — ni `bootstrap.sh`, ni
`bootstrap-agent.sh`, ni le collecteur lui‑même. Sans lui, `custom.sh` ne collecte rien : il émet un
événement `collect_status=unavailable` / `reason=missing-config` et sort en 0 (il le **dit**, il ne
fait pas semblant).

```sh
sudo install -d -o root -g root -m 0700 /etc/plume/inputs.d
```

Le répertoire **doit** être root‑only : `CMD` s'exécute **en root** (le collecteur n'a pas de
`User=`), donc y déposer un fichier revient à faire exécuter du code privilégié.

**③ Écrire la déclaration.** Un fichier `KEY=value` par source. Seuls `SOURCE` et `CMD` sont
obligatoires ; un fichier auquel il manque l'un des deux est **ignoré en silence**.

```sh
# /etc/plume/inputs.d/monapp.input
SOURCE=monapp                             # nom cherchable (source=monapp) — OBLIGATOIRE
CMD=journalctl -u monapp --since -1min --no-pager   # 1 ligne stdout = 1 événement — OBLIGATOIRE
CATEGORY=application                      # défaut : custom
SEVERITY=2                                # 0 info … 4 critique (défaut 1)
FILTER=ERROR|WARN                         # optionnel : ne garde que les lignes qui matchent (grep -iE)
MAX=100                                   # plafond de lignes PAR PASSAGE (défaut 100) — voir l'avertissement
MAXLEN=4000                               # longueur max d'une ligne (défaut 1000 ; monter pour du JSON verbeux)
TIMEOUT=45                                # borne de durée de CMD, en secondes (défaut PLUME_CUSTOM_TIMEOUT, sinon 45 ; 0 = aucune borne)
```

> ⚠️ **`CMD` a intérêt à se TERMINER, et s'il ne le fait pas il est COUPÉ.** Le collecteur exécute
> `sh -c "$CMD"` sous `timeout`, borné par `TIMEOUT` (défaut 45 s, sous la cadence de 60 s du timer).
> Au dépassement, il **publie ce que la commande avait déjà émis** puis **émet un aveu**
> (`category=config`, `collect_status=unavailable`, `reason=collection-capped`,
> `borne-de-duree`) — la coupure est donc *dite*, pas subie. **Cet aveu n'est émis que si la borne a
> été ARMÉE et que le code de retour vaut 124**, celui que `timeout` réserve au dépassement : c'est
> le seul cas où l'attribution est certaine. Sans cette condition, une commande d'exploitant sortant
> d'elle-même en 124 — code de retour parfaitement ordinaire — faisait publier « COLLECTE TRONQUÉE …
> coupée à TIMEOUT=0s », levait l'alerte livrée et faisait basculer la pastille d'une source
> **saine** (mesuré 2026‑08‑27). Un 137 (SIGKILL) n'est **plus** imputé à cette borne : `timeout`
> est invoqué sans `-k`, il n'envoie donc jamais SIGKILL, et le collecteur ne sait pas d'où il
> vient. **Mesuré sur cet arbre (2026‑08‑27)**,
> avec `CMD=sh -c 'echo debut; sleep 300'` : *avant*, le collecteur ne rendait pas la main (tué à
> 8 s par le harnais) et le spool restait **vide** — la ligne `debut`, pourtant lue, était perdue ;
> *après*, avec `TIMEOUT=3`, il rend la main en 3 s, publie `debut`, et avoue la coupure.
> `TIMEOUT=0` retire la borne : c'est alors un choix explicite, et le blocage revient. Faites quand
> même émettre à `CMD` **uniquement le nouveau, puis sortez** : la déduplication horaire (`source` +
> ligne) absorbe les recouvrements.
>
> ⚠️ **`MAX` est un plafond, pas une file d'attente — mais il ne coupe plus en silence.** Au‑delà de
> `MAX` lignes dans un passage, le surplus est **jeté** et **n'est pas** reporté au passage suivant :
> ces lignes-là ne reviendront jamais. Le collecteur **compte** ce qu'il écarte et l'**avoue** avec
> son nombre (`reason=collection-capped`, `plafond-de-lignes`), ce qui lève l'alerte « capteur
> indisponible » **une fois sa règle de catalogue activée** (voir plus bas) et fait basculer la pastille
> de *cette* source. **Mesuré (2026‑08‑27)** :
> `CMD=seq 1 10`, `MAX=3` → 3 événements publiés, **7 lignes écartées**, et l'aveu porte le 7 ;
> avant, le même passage sortait en 0 sans un mot. Le prix de ce compte est écrit : lire le surplus
> pour le compter prend du temps de collecteur — sur `CMD=yes`, `MAX=3`, `TIMEOUT=3`, le passage dure
> 3,1 s au lieu de 42 ms et déclare 32 767 998 lignes écartées ; la crête mémoire reste à 25 Mo (le
> huitième du `MemoryMax` de l'unit), le surplus n'étant jamais gardé. Dimensionnez `MAX` sur votre
> débit réel, ou resserrez `FILTER`.
>
> **Le surplus n'est lu QUE si la borne de durée est armée**, et c'est une correction datée du
> 2026‑08‑27 : compter exige de lire, et lire n'est borné que par la durée. Sur un hôte **sans
> `timeout`** — ou avec `TIMEOUT=0` — le collecteur s'arrête donc à la **MAX+1‑ième ligne**, ce qui
> suffit à *établir* la troncature sans la *compter* : l'aveu part avec « nombre inconnu » plutôt
> qu'un zéro rassurant. Sans cette correction, le remplacement de `head` par un compteur avait
> **supprimé** la borne de volume qui bornait structurellement l'exécution : mesuré sur un `PATH`
> sans `timeout`, `CMD=yes`, `MAX=3` → *avant le lot* 37 ms et 3 événements ; *pendant* le collecteur
> ne rendait **jamais** la main (tué à 8 s), spool sans un seul événement ; *après* 87 ms, 3
> événements et l'aveu.
>
> **Ce que cet aveu coûte au canal d'alerte, dit.** La clé de déduplication de l'aveu de troncature
> ne porte **pas** le nombre : elle est faite de la source et de la borne qui a coupé. Sans cela, un
> compte qui change à chaque passage produisait une clé neuve à chaque passage, donc jusqu'à
> 60 lignes par heure et par source sur un canal qui *lève une alerte* (mesuré : 4 passages dans la
> même heure → 3 clés distinctes). Le prix de ce choix est écrit aussi : dans une même heure, seul
> le **premier** compte survit au dédoublonnage du central. Les deux bornes gardent en revanche
> **deux** clés distinctes, donc leurs aveux restent cumulables dans un même passage.
>
> ⚠️ **Une borne mal écrite ne fait plus disparaître l'entrée.** `MAX=deux` faisait échouer `head` et,
> le code de retour d'un tube étant celui de son dernier maillon, l'entrée entière disparaissait avec
> un code de sortie 0 et un spool vide (mesuré 2026‑08‑27). Une borne non entière retombe désormais
> sur son défaut **et le dit** (`reason=unreadable-config`). De même, sur un hôte **sans `timeout`**, la
> borne de durée n'est pas armée — et cela aussi est avoué (`reason=missing-dependency`) plutôt que
> laissé croire.
> **Ce que chacun de ces aveux fait basculer, et pourquoi.** Une borne illisible retombe sur son défaut
> mais la source est **intégralement collectée** (mesuré : `MAX=deux` → 4 événements publiés *et*
> l'aveu) : depuis le 2026-09-09 cet aveu-là porte `collect_status=fallback` /
> `reason=unreadable-config` — un troisième état, déclaré dans `docs/CIM.md` —, la règle « capteur
> indisponible » ne se lève pas et la pastille tient ; il se requête par
> `search category=config collect_status=fallback`. Le second aveu (hôte sans `timeout`) garde
> `collect_status=unavailable` **à dessein** : la borne de durée est un garde‑fou, et un capteur qui
> tourne sans lui est bien dégradé, même quand il a tout collecté.
>
> ⚠️ **Une dernière ligne sans saut de ligne final est lue, elle aussi.** `while read` n'exécute pas
> son corps sur une ligne non terminée : une déclaration écrite `SOURCE=…\nCMD=…` **sans** `\n`
> final perdait sa dernière ligne, `CMD` restait vide, et l'entrée **entière** était écartée — une
> source déclarée qui ne collectait rien et ne le disait pas (mesuré 2026‑08‑27). Le même défaut
> existait dans la liste d'épargne du responder et dans les catalogues de contrôles
> `/etc/plume/controls.d/*.check` ; les trois lecteurs sont corrigés.

**④ Armer la cadence.** Le timer tourne toutes les 60 s (`OnUnitActiveSec=60s`).

```sh
sudo systemctl enable --now plume-custom.timer
```

**⑤ PROUVER que ça marche.** Trois vérifications, de l'agent jusqu'au central. Ne vous arrêtez pas
avant la troisième : les deux premières prouvent que le collecteur produit, pas que le central
reçoit.

```sh
# a) sur l'AGENT — jouer le collecteur à la main et LIRE son code de sortie (0 = passage complet)
sudo /usr/local/lib/plume/collectors/custom.sh; echo "code=$?"

# b) ce qu'il a produit : une enveloppe JSON par passage, en attente d'expédition
sudo ls -1 /var/lib/plume/spool/ && sudo cat /var/lib/plume/spool/custom-*.json

# c) forcer l'expédition sans attendre le timer (30 s), puis interroger le CENTRAL
sudo systemctl start plume-ship.service
curl -sS -u "<utilisateur>:<mot de passe>" \
  'http://127.0.0.1:7000/api/search?q=source%3Dmonapp&limit=5'
```

La réponse est un JSON `{"results":[…]}`. **Une liste vide est un échec**, pas un silence : la
source n'arrive pas. Dans l'interface, la même preuve se fait dans la barre *Explore* avec
`source=monapp`. Et si un collecteur s'est déclaré aveugle plutôt que de se taire :

```sh
# sur le central, la liste des capteurs qui ont DIT ne pas pouvoir collecter
search category=config collect_status=unavailable | table host, source, reason, detail
```

Tout ce qui produit du texte se collecte ainsi : un log Linux, une API REST, une base de données —
le collecteur tourne sur un hôte Linux, mais la **cible** peut être n'importe quel système.
> **Linux** (serveur ou poste, toute distribution) est couvert nativement par les collecteurs
> (`collectors/*.sh`, POSIX-sh). Un collecteur dont l'outil est absent **se désactive — et le DIT** :
> il émet un événement `category=config` avec `collect_status=unavailable` et une `reason`
> (`missing-dependency`, `missing-source`, `missing-config`, `subsystem-absent`, `unreachable`). La
> règle `config.d/rules/catalog/de-collector-unavailable.json` en lève une **alerte**, mais elle est
> livrée **désactivée** (`enabled: false`, comme la quasi-totalité du catalogue) : **activez-la** dans la console
> (rôle admin) — l'activation est enregistrée à part et survit au redémarrage. Tant qu'elle est éteinte,
> un capteur aveugle ne lève rien, et seule la requête ci-dessous le montre.
> *Jusqu'au 2026‑08‑01, il sortait silencieusement en succès : rien ne distinguait « ce capteur est
> aveugle » de « il ne s'est rien passé » — 29 des 37 capteurs livrés portaient cette forme, soit 50
> sorties muettes.* **Réserve, mesurée elle aussi :** cette alerte est **globale**. Elle ne fait pas
> (encore) basculer la pastille de la source fautive en « dégradé », parce que le daemon impute une
> alerte à un feed en cherchant `source=` **dans le texte de la règle** — et une règle générique, qui
> est justement ce qu'on veut pour ne pas énumérer les capteurs, n'en contient aucun. L'angle mort se
> voit donc par l'alerte et par cette requête, pas par la pastille :
> ```sh
> search category=config collect_status=unavailable | table host, source, reason, detail
> ```
> **Le capteur de ressources (`resources.sh`) se laisse ÉPROUVER sans machine.** Trois leviers ne servent
> qu'à cela et ne changent rien en exploitation : `PLUME_PROC_ROOT` (racine de `/proc`, défaut `/proc`),
> `PLUME_SYS_ROOT` (racine de `/sys`, défaut `/sys` — c'est là que vivent les sondes thermiques) et
> `PLUME_CONTROLS_ROOT` (répertoire des catalogues de contrôles d'exploitant lus par `controls.sh`, défaut
> `/etc/plume/controls.d` — le troisième chemin d'entrée d'exploitant, détournable depuis le 2026-09-09 comme
> ses deux voisins, pour qu'un témoin l'exerce sans écrire dans `/etc`) et
> `PLUME_DISK_TARGET` (cible du `df`, défaut `/`). Les gardes de CI fabriquent un `/proc`, un `/sys` et un
> `df` de toutes pièces — sources vides, deux processeurs, une sonde illisible — et exécutent le capteur
> TEL QU'IL EST LIVRÉ contre eux, au lieu de laisser la machine de CI décider de ce qui est éprouvé.
> Depuis le 2026-09-08, `temp_c` est la température du processeur LE PLUS CHAUD et `temp_cpu_packages`
> dit sur combien de processeurs elle porte ; une sonde présente mais illisible s'avoue avec sa clé.
> **`bootstrap-agent.sh` n'installe que trois collecteurs** — `resources` (métriques), `integrity` (FIM)
> et `ship` (expédition). *Mesuré le 2026‑08‑01 sur Ubuntu 24.04 Server : après un `bootstrap-agent.sh`
> par défaut, le SOC ne reçoit **aucun** événement de sécurité — seulement des métriques et des
> battements `category=health`.* Les autres sont **opt‑in en deux temps** (règle d'or : on installe sans
> activer) :
> ```sh
> sudo env PLUME_EXTRA_COLLECTORS="journal auditd" bash bootstrap-agent.sh   # installe, N'ACTIVE PAS
> sudo systemctl enable --now plume-journal.timer plume-auditd.timer         # l'opérateur active
> ```
> **En conteneur ou en cluster, ce geste n'a pas cette forme** (les collecteurs shell sont un artefact d'hôte) : voir [docs/TROIS-MODES.md §3.3](docs/TROIS-MODES.fr.md).
> `journal` (→ `category=auth`, sources `sshd`/`sudo`/`su`) est **immédiatement** productif. `auditd`
> (→ `category=exec`) a besoin, en plus, que le **noyau** journalise les `execve` — c'est une politique
> d'audit, pas un réglage du collecteur. Deux commandes :
> ```sh
> sudo apt install auditd                                       # absent d'une Ubuntu Server par défaut
> sudo sh /usr/local/lib/plume/plume-audit-rules-load.sh         # posé par bootstrap-agent.sh
> ```
> Le chargeur **REFUSE un chargement partiel** : il dérive du gabarit le nombre de règles attendues *par
> clé*, le compare à ce que `auditctl -l` rapporte réellement, et échoue en nommant la clé manquante.
> C'est nécessaire parce que **`augenrules --load` s'arrête à la première règle en échec sans revenir en
> arrière** : la machine reste à moitié armée. *Mesuré le 2026‑08‑01 sur le gabarit précédent : **12
> règles déclarées, 6 chargées** ; le gabarit livré aujourd'hui charge **8/8** sur une Ubuntu Server
> vierge, parce que ses chemins propres au site sont désormais commentés et placés **après** les règles
> de base — une erreur dans vos ajouts ne peut plus décapiter le socle.*
>
> La règle `execve` **64 bits est active par défaut** : sans elle `category=exec` reste **vide** sur un
> amd64. *Mesuré le 2026‑08‑01, même VM, même charge (build de 100 unités de compilation) : gabarit
> précédent (`arch=b32` seul) → **0** événement `category=exec` ; gabarit actuel → **533**.* Elle a un
> **coût en volume, chiffré** dans
> [`docs/ENDPOINT-SECURITY.md`](docs/ENDPOINT-SECURITY.fr.md#4bis-coût-de-la-règle-execve-mesuré) — lisez-le
> avant de déployer sur une flotte, avec les deux leviers pour réduire sans redevenir aveugle.
> *Mesuré le 2026‑08‑01, Ubuntu 24.04.4 amd64 : gabarit tel quel → 6 règles chargées sur 12 et **0**
> enregistrement `EXECVE` ; les deux pièges corrigés → 9 règles et `category=exec` alimenté.*
>
> **Windows** (poste, entreprise, Windows Server) a un **collecteur natif PowerShell clé-en-main** — événements · pare-feu · réseau · Defender — dans **[`collectors/windows/`](collectors/windows/)** : copiez-le, planifiez-le (tâche toutes les 5 min), il POST directement au central. **macOS** : via un scripted input (`log show`).
> **En conteneur ou en cluster, ce geste n'a pas cette forme** (les collecteurs shell sont un artefact d'hôte) : voir [docs/TROIS-MODES.md §3.3](docs/TROIS-MODES.fr.md).

#### Les collecteurs livrés — quarante existent, trois s'installent

Cet écart est **délibéré** (« on installe sans activer ») mais il n'était visible nulle part. Il l'est
ici. Les chiffres sont **dérivés de l'arbre**, pas recopiés — la commande qui les redonne est sous le
tableau.

`collectors/` livre **40 scripts shell**, dont `lib.sh` (bibliothèque partagée, jamais exécutée
seule). S'y ajoutent un relais Python (`minio-audit-relay.py`) et le collecteur Windows PowerShell
(`collectors/windows/`). Ce qui s'installe par défaut :

| Installateur | Installe | Active | Ce qui reste dehors |
|---|---|---|---|
| `bootstrap-agent.sh` (agent) | **3** — `resources` `integrity` `ship` | les 3 | tout le reste, via `PLUME_EXTRA_COLLECTORS="…"` ou un drapeau `PLUME_WITH_*` (11 existent) |
| `bootstrap.sh` (central) | **12** | **7** timers | `respond` `falco` `crowdsec` `kube-state` `pod-logs` `prom-scrape` sont installés puis **explicitement désactivés** — à activer à la demande |

Sur un agent par défaut, seuls **deux** capteurs collectent (`resources` = métriques, `integrity` =
FIM) ; `ship` expédie. **Aucun événement de sécurité** n'arrive tant que rien d'autre n'est activé.

| Collecteur | Ce qu'il remonte | Prérequis hors plume |
|---|---|---|
| `resources` ★ | CPU, mémoire, swap, disque, température, réseau → table `metric` | — |
| `integrity` ★ | FIM natif : fichiers, unités systemd et drop‑ins, persistance | — |
| `ship` ★ | *(pas un capteur)* expédie le spool vers le central | — |
| `journal` | journald → `category=auth` (`sshd`, `sudo`, `su`) | — |
| `auditd` | log auditd → `category=exec`, accès fichiers, élévation | `auditctl` + règles chargées |
| `audit` | *(remplacé par `auditd`, désactivé par `bootstrap.sh`)* | `ausearch` |
| `controls` | catalogue de contrôles « zéro‑trou » : ce qui devrait défendre défend‑il | `systemctl`, `sysctl` (autres facultatifs) |
| `firewall` | empreinte d'intégrité du ruleset nftables | `nft` ou `iptables` |
| `nft` | compteurs des sets nft (blocklists) → `metric` | `nft`, `jq` |
| `ufw` | couche pare‑feu hôte UFW, distincte de nft | `ufw` |
| `conntrack` | flux réseau entrant/sortant | `ss` |
| `origin-drop` | rend visibles les paquets rejetés par le pare‑feu d'origine | `nft` |
| `portscan` | balayage de ports vu par la table nft `plume-portscan` | `nft` |
| `portprobe` | sondage *low‑and‑slow* sur la même table | `nft`, `jq` |
| `bans` | bans actifs de tous les backends → `category=ban` | `cscli` / `fail2ban-client` |
| `crowdsec` | alertes CrowdSec | `cscli` |
| `falco` | détections eBPF de Falco (JSON) | Falco installé |
| `suricata` | `eve.json` de Suricata | Suricata installé |
| `clamav` | antivirus ClamAV sur les fichiers nouveaux | `clamscan` / `clamdscan` |
| `yara` | scan YARA des chemins surveillés | `yara` + vos règles |
| `vuln` | vulnérabilités des images déployées | `trivy`, `crictl` |
| `imgdrift` | dérive de digest : nouveau build poussé sur le même tag | `skopeo`, `crictl` |
| `containerd` | images tirées, conteneurs démarrés (CRI) | `crictl`, `jq` |
| `kube-state` | état du cluster k8s/k3s → `metric` + events | `kubectl` |
| `kube-audit` | log d'audit de l'API Kubernetes | accès au fichier d'audit |
| `kube-rbac` | RBAC Kubernetes (qui peut quoi) | `kubectl` |
| `pod-logs` | logs des pods, filtrés sécurité | accès `/var/log/pods` |
| `dataaccess` | accès aux données (façon Varonis) | règles auditd |
| `dataacl` | carte des droits d'accès aux données | — |
| `minio` | gouvernance d'accès MinIO / S3 | `mc` |
| `minio-audit-relay.py` | télémétrie d'accès objet MinIO (relais, long‑running) | MinIO configuré |
| `mail` | logs mailserver (postfix / dovecot) | accès aux logs |
| `web` | access‑logs Traefik (JSON) | accès aux logs |
| `cloudflare` | *firewall events* Cloudflare (WAF / Bot / RateLimit) | jeton API |
| `cloudflare-http` | requêtes HTTP 4xx/5xx vues au *edge* | jeton API |
| `prom-scrape` | *scrape* d'endpoints `/metrics` (remplace Prometheus) | vos cibles |
| `custom` | **vos sources**, sans code (cf. ci‑dessus) | — |
| `engagement-adapter` | exemptions d'*enforcer* pour un engagement autorisé | selon backend |
| `respond` | *(pas un capteur)* applique les actions décidées par le central | selon backend |
| `backup` | *(pas un capteur)* sauvegarde compacte + rotation | — |
| `windows/` | Windows : événements · pare‑feu · réseau · Defender, POST direct | PowerShell |

★ = installé **et activé** par `bootstrap-agent.sh`.

Pour redériver ces chiffres depuis l'arbre plutôt que de nous croire :

```sh
ls collectors/*.sh | wc -l                                     # scripts livrés
grep -cE '^\s*install -m0755 "\$SRC/collectors/' bootstrap.sh  # installés par le central
grep -cE '^\s*systemctl enable --now plume-[a-z-]+\.timer' bootstrap.sh   # activés par le central
```

Un collecteur dont l'outil est absent **se désactive — et le DIT** (`collect_status=unavailable`,
avec une `reason`) : voir l'encadré plus haut et la requête qui les liste.

**2. Extraire des champs d'un format inconnu (parser).** Déposez `config.d/parsers/<nom>.json` : une regex à groupes nommés `(?P<champ>…)` transforme le texte brut en champs structurés, cherchables et mappables au CIM — sans rebuild.

```json
{ "name": "monapp — erreurs", "source": "monapp",
  "pattern": "^(?P<ts>\\S+) (?P<level>\\w+) (?P<msg>.+)$", "enabled": true }
```

Un DSL déclaratif plus riche est documenté dans [`docs/PARSER-DSL.md`](docs/PARSER-DSL.fr.md).

**Sigma.** Un **importeur** [Sigma](https://github.com/SigmaHQ/sigma) est livré (`plume-daemon sigma-import`, unitaire
ou en masse, avec `--dry-run`) ; **4 règles Sigma d'exemple** sont dans `config.d/sigma/`. Ce n'est **pas un moteur Sigma
complet** : il traduit le **sous-ensemble exprimable en GXQL**, et ce qu'il ne sait pas traduire fidèlement est
**flaggé**, jamais deviné — la matrice exacte des constructions supportées et refusées est dans
[`docs/SIGMA-IMPORTER.md`](docs/SIGMA-IMPORTER.fr.md) §4 et §6. Le **taux d'acceptation sur le dépôt SigmaHQ complet
n'est pas mesuré** à ce jour : nous ne publierons ce chiffre qu'une fois le banc passé.

**Le contenu de détection livré ne se limite pas à ces exemples Sigma.** À côté d'eux, le dépôt livre
**37 règles de catalogue** dans `config.d/rules/catalog/` — une bibliothèque mappée CIM + ATT&CK, désactivée
par défaut **sauf 1 règle active** (`de-detection-content-mutated.json`, qui signale une modification du contenu
de détection) et activée règle par règle selon la télémétrie branchée, décrite dans
[`docs/DETECTION-CATALOG.md`](docs/DETECTION-CATALOG.fr.md) — et **10 règles overlay** à la racine de
`config.d/rules/`, **dont 7 actives** au démarrage ; le binaire sème en plus ses propres règles de base
(`daemon/src/seeds.rs`). Ces comptes sont comparés à l'arbre par
[`check_a_published_rule_count_is_the_count_shipped.py`](.github/scripts/check_a_published_rule_count_is_the_count_shipped.py) ;
pour les redériver :

```sh
git ls-files 'config.d/sigma/*' | wc -l                        # règles Sigma d'exemple
git ls-files 'config.d/rules/catalog/*.json' | wc -l           # règles de catalogue
grep -L '"enabled": *false' config.d/rules/catalog/*.json | wc -l  # sauf N actives
git ls-files 'config.d/rules/*.json' | grep -vc /catalog/      # règles overlay à la racine
grep -L '"enabled": *false' config.d/rules/*.json | wc -l      # dont actives
```

Une règle **sans** champ `enabled` démarre active : le chargeur lui donne `true` par défaut.

**3. Détecter et agir.** Ajoutez une **règle** (`config.d/rules/*.json` : requête GXQL + seuil) ou un **playbook** (`config.d/playbooks/*.json` : requête → action). Parsers, règles et playbooks sont aussi **créables/éditables dans l'interface** (rôle admin) ; le fichier reste la source durable, versionnée en git.

Les fichiers de `config.d/` sont chargés au démarrage de façon **idempotente** (un overlay l'emporte sur le builtin de même nom) ; un fichier invalide est **ignoré avec un avertissement**, jamais un crash. Vue d'ensemble des points d'extension (parser · connecteur · détection · threat-intel · enforcer) et modèle *bring-your-own-vendor* : **[`docs/SDK.md`](docs/SDK.fr.md)**.

## Sous-commandes de `plume-daemon`

Le binaire porte, à côté du démon, les gestes d'exploitation de la ligne de commande. **Ce tableau est
DÉRIVÉ de la table que `plume-daemon --help` rend** (`SUBCOMMANDS`, `daemon/src/main.rs`), et la garde
[`check_operator_surface_is_documented.py`](.github/scripts/check_operator_surface_is_documented.py)
refuse qu'une sous-commande déclarée par le code n'ait pas sa ligne ici — mesuré le 2026-09-09 : vingt et
une sur vingt-deux n'en avaient aucune, dont `backup-classify`, le correctif « côté produit » de `P4.4-n` que
personne ne nommait (`P4.1-u`). La colonne de droite est le texte d'aide du binaire, tel quel.

| Sous-commande | Ce qu'elle fait (texte de `--help`) |
|---------------|-------------------------------------|
| `hashpw` | hash argon2 d'un mot de passe (stdin si omis) |
| `secret-des-gestes` | empreinte argon2id du secret des gestes pour `PLUME_GESTURE_SECRET_FILE` (secret lu sur stdin, ou `--generer` : engendré et affiché une fois sur stderr) — voir `docs/TROIS-MODES.md` §3.11 |
| `respond` | boucle du moteur de réponse (service séparé) |
| `verify` | vérifie la chaîne d'intégrité du ledger |
| `verify-control` | `[--export <f> [--prev <hash>]]` — vérifie la chaîne d'intégrité du journal du PLAN DE CONTRÔLE (accès superadmin, ouvertures d'urgence) et son ancre (points de contrôle signés, clé publique épinglée `PLUME_LEDGER_PUBKEY`), dans la base ou dans une copie exportée ; 0 = intègre et ancrée, ou journal vierge, 1 = rupture ou réécriture nommée, 2 = AUCUN verdict. Une chaîne intègre sort en **2** sans `PLUME_LEDGER_PUBKEY`, ou tant qu'un maillon n'a pas son propre point de contrôle (base antérieure à l'ancre, clé de signature absente à l'écriture) : un script qui alerte sur un code non nul le verra |
| `ledger-export` | export JSONL du ledger |
| `ledger-verify-export` | vérifie un export hors-ligne (une tranche répétée à l'identique est écartée et dite, une fourche accusée) |
| `scim-token` | génère/affiche le jeton SCIM |
| `token` | jetons d'agent |
| `sigma-import` | importe des règles Sigma |
| `retention` | applique la rétention maintenant |
| `purge` | purge ciblée (cf. docs/PURGE.md) |
| `backup` | sauvegarde chiffrée |
| `restore` | restaure une sauvegarde |
| `backup-verify` | vérifie une sauvegarde (structure ; restauration complète si la clé de lecture est fournie) |
| `restore-drill` | exercice de restauration : depuis quand aucun n'a eu lieu, ou enregistre une attestation |
| `chiffrer-au-repos` | chiffre une base EXISTANTE restée en clair. IRRÉVERSIBLE : exige une clé explicite, PLUME_DB_KEY_ESCROWED=1, et produit une sauvegarde VÉRIFIÉE PAR RESTAURATION avant de basculer |
| `backup-prune-plan` | plan de purge des sauvegardes (lecture seule) |
| `backup-classify` | classe de rétention d'un nom de sauvegarde, une ligne « <nom> <classe> » par nom (stdin si aucun argument ; sortie 3 si un nom est inclassable, donc jamais purgé) |
| `cold-escrow` | met à l'abri les jours froids scellés sous `<destination>/cold` (copie verbatim incrémentale, jamais de suppression ; ce que le planificateur natif fait après chaque cycle) — binaire bâti avec `cold_tier`, sinon l'aide la dit INDISPONIBLE |
| `cold-backup-plan` | plan de mise à l'abri des jours froids, lecture seule, pour un exécutant externe — binaire bâti avec `cold_tier` |
| `migrate-check` | compare le schéma live au code (lecture seule) |
| `db-stats` | occupation disque SQLite (lecture seule) |
| `integrity-check` | intégrité de la base, en lecture seule : `quick_check` (ou `integrity_check` avec `--full`), plus `cipher_integrity_check` sous clé ; une ligne JSON, sortie 0 saine, 1 corrompue, 2 refus de conclure, 78 fichier de clé illisible. Ne crée ni ne délie `-wal`/`-shm`, ne crée jamais une base absente. Accepte un chemin : une copie DÉCHIFFRÉE s'examine dans un environnement sans `PLUME_DB_KEY` |
| `reindex` | répare des index désaccordés de leur table (entrée d'index sans ligne, ligne sans entrée) : juge d'abord par le contrôle complet d'`integrity-check`, n'écrit que si TOUTES ses lignes sont de cette classe, relit chaque nom d'index au schéma, un `REINDEX` par transaction, rejuge après ; une ligne JSON, sortie 0 saine ou réparée, 1 non réparée (`--dry-run` : plan dit, rien d'écrit), 2 refus sans rien écrire, 78 fichier de clé illisible. Hors `--dry-run`, exige `--accepter-les-ecritures-refusees` : à côté du démon vivant, ses écritures qui attendent le verrou plus de 5 s sont refusées (lot du spool rejoué, récepteur HTTP en 503, alerte de règle qui peut se perdre). Ne crée jamais une base absente |
| `fts-compact` | fusionne les segments de l'index plein-texte (rend les octets morts des purges) |
| `spool-requeue` | remet dans la file d'ingest les lots mis en QUARANTAINE (écartés après un ROLLBACK, donc rejouables et absents de la base). N'ouvre PAS la base : le geste reste disponible quand le démon refuse de servir |

## Configuration : les variables `PLUME_*`

**Où on les pose, et qui gagne.** Toute la configuration passe par des variables `PLUME_*`, et la
précédence est la même **dans les trois modes de déploiement** : `environnement` **>** fichier de
configuration **>** défaut compilé. Le fichier est `/etc/plume/soc.conf` sur un central hôte (0640,
`root:soc`), `/etc/plume/plume.conf` sur un agent, `.env` en Docker, le `Secret`/`env:` du
`Deployment` en k3s. Le fichier est **préférable pour un secret** : contrairement à l'environnement,
il n'est pas lisible via `/proc/<pid>/environ`.

> ⚠️ En Docker, le service `soc` du `docker-compose.yml` **énumère** ses variables : une variable que
> vous ajoutez à `.env` **sans l'ajouter au bloc `environment:`** n'atteint jamais le conteneur. Le
> réglage semble posé et ne mord pas.
>
> Les trois réglages de la garde des sorties et de l'hôte strict (`PLUME_SSRF_BLOCK_PRIVATE`,
> `PLUME_SSRF_ALLOW`, `PLUME_HOST_STRICT`) y sont relayés depuis `.env`, vides par défaut (lus comme
> absents). Hôte natif : `/etc/plume/soc.conf` ; k3s : `env:` du `Deployment` (`deploy/k3s.yaml` ne les
> pose pas, le défaut s'applique).

### Ce que ce document couvre, et ce qu'il ne couvre pas

Soyons exacts plutôt que rassurants, et comptons **sur l'arbre** plutôt que de promettre. **Relevé
du 2026-09-09**, rendu par la garde citée juste après : le démon et les collecteurs lisent **321**
variables `PLUME_*` distinctes. **164** apparaissent dans au moins un document livré ; **157**
n'apparaissent dans **aucun**. Ce README en nomme **107** — et voici le critère, parce qu'un compte
sans critère est irréfutable donc inutile : **un jeton `PLUME_[A-Z0-9_]+` distinct, écrit en toutes
lettres**. Une cellule qui abrège — un nom entier, puis des suffixes seuls — ne nomme *que le
premier* pour ce critère, ni pour la garde ni pour l'exploitant qui cherche le nom complet ; les
tableaux ci‑dessous n'abrègent donc plus aucun levier, et neuf des quinze abréviations retirées le
2026-08-30 étaient la SEULE trace d'un levier dans tout le corpus. Il en nommait **8** avant cette
section.

**Et ce compte ne dérivera plus en silence** : la garde
[`check_operator_surface_is_documented.py`](.github/scripts/check_operator_surface_is_documented.py)
dérive ces mêmes listes des sources à chaque poussée, publie le nombre de leviers qu'aucun document
ne cite, et **refuse qu'il augmente**. Elle applique le même critère aux onglets de la console, aux
capteurs livrés et aux modes de déploiement — pour ceux-là, le plafond est **zéro** (`P9.7-b`).

La section ci‑dessous documente donc **une sélection** : les leviers qu'un exploitant a une raison de
toucher, groupés par usage. Elle ne couvre pas les 321, et un document qui prétendrait le contraire
serait pire que le silence. Le reste est porté par une clé ouverte de
[`docs/ROADMAP.md`](docs/ROADMAP.md), et se dérive avec les commandes ci‑dessous.

**Alors dérivez la liste plutôt que de nous croire — et UNE SEULE lecture fait foi.** C'est celle de
la garde, pour une raison simple : c'est la seule qui rougit en intégration continue. Elle rend ses
propres listes, un nom par ligne et rien d'autre, donc ce document la **cite** au lieu de
réimplémenter sa règle de lecture (le faire une troisième fois, c'était le défaut, pas le remède) :

```sh
# 1. La liste COMPLÈTE des leviers lus par le code de production — un par ligne
python3 .github/scripts/check_operator_surface_is_documented.py --liste=lus

# 2. Ceux qu'aucun document ni `.env.example` ne cite — la population exacte du cliquet
python3 .github/scripts/check_operator_surface_is_documented.py --liste=sans-doc

# 3. Les comptes, sans verdict
python3 .github/scripts/check_operator_surface_is_documented.py --mesure
```

**La valeur par défaut à côté du nom est rendue par la garde elle-même** — c'est ce que deux
approximations `grep` publiées ici jusqu'au 2026-09-09 rendaient en minorant (elles ne suivaient ni
un levier nommé par une constante, ni un tableau littéral de noms dans une boucle), avec un total
daté qui vieillissait à chaque levier ajouté. Elles sont retirées : **une seule lecture fait foi**,
et elle ne vieillit pas.

```sh
# 4. Chaque levier lu, AVEC sa valeur par défaut (« — » quand le code n'en pose aucune de littérale)
python3 .github/scripts/check_operator_surface_is_documented.py --liste=defauts

# 5. Où une variable donnée est lue, et ce qu'elle vaut par défaut
grep -rn 'PLUME_RETENTION_DAYS' daemon/src collectors --exclude-dir=tests
```

Sur une instance qui tourne, un administrateur lit les valeurs
**effectives** d'une liste sûre de 26 clés (jamais un secret) via `GET /api/system/diag`.

### Ma base grossit — qu'est-ce qui grossit ?

La question se pose toujours trop tard, et la réponse existe déjà. Trois instruments, du moins cher au
plus cher :

1. **`plume-daemon db-stats`** — les postes en un coup d'œil, sans parcourir la base. Il vous dit
   lui-même comment aller plus loin, et le coût de le faire.
2. **`plume-daemon db-stats --par-objet`** — la ventilation complète : chaque poste, et les plus gros
   objets NOMMÉS. Il parcourt **toutes** les pages du fichier ; comptez une bonne dizaine de secondes
   sur une base chargée, et ne le lancez pas pendant une fenêtre d'ingestion serrée.
3. **La série `plume_db_poste_bytes`** — le même relevé, écrit tout seul à la cadence de
   `PLUME_VENTILATION_INTERVAL_S`, donc consultable dans le temps sans rien lancer :

   ```
   metric plume_db_poste_bytes by poste | timechart span=1d avg(value)
   ```

**Ce que ces instruments font quand ils ne savent pas.** La ventilation vérifie que sa comptabilité
FERME — que la somme des postes rend bien la taille du fichier. Quand elle ne ferme pas, elle
n'écrit **aucune** ligne : la série porte alors un TROU, visible dans le graphe, et une seconde série
`plume_db_ventilation_ok` passe à `0`. Un creux dans la courbe n'est donc jamais « la base a maigri » —
c'est « ce jour-là, le relevé a refusé de conclure ». Les deux se distinguent à l'œil, et c'est
délibéré : un chiffre inventé serait pire qu'une absence.

**Ce qu'ils ne disent pas.** Ni pourquoi un poste grossit, ni s'il devrait. La ventilation nomme le
poste et les objets ; le raisonnement reste le vôtre.

### Les leviers qu'on a une raison de toucher

Les valeurs entre crochets sont les **défauts lus dans les sources** ; celles marquées *(dérivé)*
viennent d'une constante — la commande 5 ci‑dessus la donne.

**Identité et exposition du central**

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_ADDR` | interface et port d'écoute | `127.0.0.1:7000` |
| `PLUME_HOST` | hôte attendu — **garde anti‑DNS‑rebinding**, un écart rend `421` | `plume.localhost` |
| `PLUME_HOST_STRICT` | `1` = n'accepte plus le *loopback* d'office, seulement les FQDN de `PLUME_HOST` ; vide ou `0` = non stricte (FQDN de `PLUME_HOST` et *loopback* acceptés), toute autre valeur aussi, et le démarrage le dit. Non strict par défaut parce qu'un client en boucle locale (`curl http://127.0.0.1:7000`, agent poussé vers `127.0.0.1:7000` en Docker) recevrait `421` | `0` |
| `PLUME_SSRF_BLOCK_PRIVATE` | garde des sorties (connecteurs, destinations, canaux, fournisseurs d'identité OIDC et LDAP, fournisseurs d'IA) envers les adresses privées `10/8`, `172.16/12`, `192.168/16`. **Vide (défaut)** : refusées pour une cible saisie par l'API (canal, destination, connecteur, fournisseur d'identité OIDC ou LDAP, fournisseur d'IA — dès la saisie, puis à l'appel ou à la connexion à l'annuaire), admises pour une cible de configuration (canal semé par `PLUME_NOTIFY_NTFY_URL`, objets d'une surcouche `config.d`) ; `0`/`false`/`no`/`off` = admises partout ; `1`/`true`/`yes`/`on` = refusées partout, configuration comprise ; une valeur non reconnue vaut le défaut et est dite. Loopback, link-local (dont `169.254.169.254`) et ULA IPv6 restent refusés quelle que soit cette valeur ; seule une cible listée dans `PLUME_SSRF_ALLOW` y échappe. La connexion d'un fournisseur d'identité LDAP à son annuaire est jugée par cette garde avant toute connexion (`ldap://` et `ldaps://` seuls, `ldapi://` et un hôte vide refusés ; une URL d'annuaire vide n'est pas jugée : fournisseur non configuré). La ligne `[ssrf]` du démarrage dit la politique retenue (détail : [docs/CONNECTOR-PRESETS.md](docs/CONNECTOR-PRESETS.fr.md)) | vide |
| `PLUME_SSRF_ALLOW` | exemptions de la garde des sorties : hôtes **exacts** et/ou IP ou CIDR séparés par des virgules (ex. `10.20.0.0/16,192.0.2.10`). **Toute** la garde est levée pour ces cibles, pas seulement le privé : n'y mettre qu'un réseau que vous tenez | vide |
| `PLUME_USER` / `PLUME_PASS_HASH` | compte admin ; le hash vient de `plume-daemon hashpw`. Hash vide → **mode SETUP** | `admin` / vide |
| `PLUME_TRUSTED_PROXIES` | reverse proxies dont on accepte l'IP réelle. Liste explicite non vide : un pair de la liste qui envoie `X-Forwarded-Proto: https` (chaque valeur de chaque ligne à `https`) fait aussi poser `Secure` et HSTS, en repli de `PLUME_TLS_TERMINATED_UPSTREAM` (prioritaire) ; liste vide : l'en-tête n'est jamais lu pour cela | vide |
| `PLUME_TLS_TERMINATED_UPSTREAM` | `1` = le reverse proxy sert le HTTPS et parle au démon en clair : cookie `Secure` et HSTS posés comme avec le TLS natif (un accès direct en http au démon perd alors son cookie). Posé à `1` dans `deploy/k3s.yaml`, dont l'Ingress ne sert que du HTTPS | vide |
| `PLUME_SESSION_TTL_S` | durée d'une session web | `43200` |
| `PLUME_SESSION_KEY` | fichier de la clé qui signe les cookies de session (hex, au moins 32 octets), engendrée en 0600 au premier démarrage si absente ; un contenu lu qui n'est pas une clé est remplacé, une entrée illisible n'est jamais écrasée. Emplacement non inscriptible : clé gardée en mémoire, les sessions tombent au redémarrage, et le journal le dit. En k3s, préférer `PLUME_SESSION_SECRET_FILE` (Secret monté en lecture seule, hors du volume de données) | `/var/lib/plume/db/session.key` |
| `PLUME_SESSION_SECRET` | secret de signature fourni par l'exploitant (au moins 32 octets ; en dessous, avertissement au démarrage), prioritaire sur `PLUME_SESSION_KEY` ; le journal de démarrage dit d'où vient la clé, jamais sa valeur | vide |
| `PLUME_SESSION_SECRET_FILE` | chemin d'un fichier monté en lecture seule qui porte ce secret (**préféré**, *fail‑closed*), prioritaire sur `PLUME_SESSION_SECRET` ; au moins 32 octets ; posé mais absent, vide, illisible, blanc ou plus court → refus de démarrer (code 78) | vide |
| `PLUME_SESSION_SECRET_REF` | référence de secret (`file:`, `env:`, `literal:`, `vault:`), prioritaire sur `PLUME_SESSION_SECRET_FILE` ; au moins 32 octets ; source absente, cassée ou plus courte → refus de démarrer (code 78) | vide |
| `PLUME_MULTI_TENANT` | mode multi‑tenant (une base + une clé par tenant) | `0` |

**Enrôler un agent** — posés dans `/etc/plume/plume.conf`, jamais sur la ligne de commande.

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_CENTRAL` | URL du central vers lequel pousser | `http://127.0.0.1:7000` |
| `PLUME_TOKEN` | jeton *Bearer* d'agent (préféré) | vide |
| `PLUME_USER` / `PLUME_PASS` | repli *basic auth* si pas de jeton | vide |
| `PLUME_HOST_HEADER` | force l'en‑tête `Host` quand on joint le central par IP | vide |
| `PLUME_TLS_CACERT` / `PLUME_TLS_CERT` / `PLUME_TLS_KEY` | mTLS côté agent | vide |
| `PLUME_SHIP_ALLOW_PLAINTEXT` | `1` autorise `ship.sh`, `respond.sh`, `prom-scrape.sh` et `engagement-adapter.sh` à parler en `http://` à un central HORS boucle locale (jeton et données lisibles, actions et exemptions falsifiables sur le réseau, avertissement à chaque passage) ; sinon refus nommé, code 2, sans appel au central : `ship.sh` n'expédie ni n'évince rien, `respond.sh` n'exécute aucune action, `prom-scrape.sh` ne scrape rien, `engagement-adapter.sh` révoque ses exemptions (REVERT-ALL ; son dead-man `revert-expired` n'est pas concerné). `https://` et `http://` vers 127.0.0.0/8, `::1`, `localhost` n'en ont pas besoin. Chaque unité lit son PROPRE fichier d'environnement (`plume.conf`, `responder.conf`, `prom.conf`, `engagement-adapter.conf`) : l'opt-in se pose dans chacun. Le collecteur Windows (`plume-collector.ps1`) applique la même porte (code 2 avant toute lecture de journal ; opt-in par son environnement ou `C:\ProgramData\plume\plume.conf`) | `0` |

**Où vivent les données**

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_DB` | fichier SQLite | `/var/lib/plume/db/plume.db` |
| `PLUME_SPOOL` | spool d'expédition côté agent | `/var/lib/plume/spool` |
| `PLUME_SPOOL_MAX_FILES` | plafond du spool de l'hôte (fichiers) : au-delà, `ship.sh` évince les PLUS ANCIENS, l'avoue au central par une enveloppe de disponibilité qui porte le compte (`spool-full`) — la perte n'est jamais silencieuse ; un refus permanent (400/413/415/422) part dans `$STATE/refuses/` et est avoué (`ingest-refused`). Chaque fichier est RENOMMÉ dans `$STATE/envoi/` (privé, `PLUME_STATE` doit être inscriptible, sinon refus nommé, code 2, spool conservé) et lu de là seulement : un nom du spool remplacé pendant le passage (lien symbolique, tube ; lien dur quand spool et état sont sur le même volume ; entre deux volumes `mv` recopie et seul `fs.protected_hardlinks=1` borne : sans lui, `ship.sh` dit `ATTENTION` à chaque passage) n'est jamais lu, il part dans `$STATE/refuses/` et est avoué (`spool-substitue`) ; un fichier gardé pour réessai revient au spool, et si un répertoire occupe son nom il reste dans `$STATE/envoi/` (dit sur stderr) et repart au passage suivant | `5000` |
| `PLUME_STATE` | filigranes des collecteurs | `/var/lib/plume/state` |
| `PLUME_CONFIG_DIR` | overlays `config.d` (parsers, règles, playbooks) | `/usr/local/share/plume/config.d` |
| `PLUME_WEB` | racine de la PWA servie | `/usr/local/share/plume/web` |

**Chiffrement au repos** — voir la section dédiée plus haut ; **une base neuve naît chiffrée** sous une clé engendrée, une base existante restée en clair n'est pas convertie.

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_DB_KEY_FILE` | chemin d'un fichier‑clé monté en lecture seule (**préféré**, *fail‑closed*) | vide |
| `PLUME_DB_KEY` | passphrase SQLCipher — lisible via `/proc/<pid>/environ` | vide |
| `PLUME_DB_EN_CLAIR_ASSUME` | `1`/`true`/`yes`/`on` déclare VOULUE une base en clair (aucune clé, ni explicite ni automatique) : tait l'avertissement de santé non purgeable posé au démarrage tant que la base est lisible par `sqlite3` nu (remède : `chiffrer-au-repos`). En mode multi‑tenant, il tait aussi le même avertissement pour toute base de tenant ouverte en clair, sans clé appliquée à ce tenant. Jamais de refus : le clair reste le mode rétrocompatible | vide |

**Sauvegarde et reprise** — toutes détaillées dans [`docs/DR-plume-restore.md`](docs/DR-plume-restore.fr.md).

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_BACKUP_INTERVAL` | secondes entre deux sauvegardes ; **`0` = aucune sauvegarde** | `0` |
| `PLUME_BACKUP_KEEP` | rétention *keep‑N* | `24` |
| `PLUME_BACKUP_DEST` | répertoire local de destination | `<dir(PLUME_DB)>/backups` |
| `PLUME_BACKUP_ON_START` | `1` = une sauvegarde au démarrage **même** devant une archive fraîche ; à `0`, la première sauvegarde est dérivée de la plus récente archive (tout de suite s'il n'y en a aucune ou qu'elle est plus vieille que l'intervalle, sinon le reste de l'intervalle) | `0` |
| `PLUME_BACKUP_AGE_RECIPIENT` | clé **publique** age pour un séquestre hors machine | vide |
| `PLUME_BACKUP_SIGNING_KEY_FILE` | chemin du fichier de clé **privée** de signature des archives (`plume-daemon backup-signing-keygen --out <fichier>`), relu à chaque sauvegarde, à monter en lecture seule. Vide : une archive au destinataire est produite **non signée**, sa ligne de résultat le dit et un événement de santé non purgeable le signale ; sa restauration exige alors `restore --allow-unsigned` | vide |
| `PLUME_BACKUP_TRUSTED_SIGNERS` | clé(s) **publique(s)** de confiance (`plume-sig-ed25519:…`, séparées par des virgules ou des blancs), lues par `restore` et `backup-verify` ; une archive au destinataire signée ne se restaure que si sa clé y figure ; une entrée mal formée refuse la restauration et la vérification | vide |
| `PLUME_BACKUP_REVOKED_SIGNERS` | clé(s) **publique(s) révoquée(s)**, même forme et même analyseur que les clés de confiance, lues par `restore` et `backup-verify`, et par le nœud qui sauvegarde ; une archive dont la signature se vérifie sous une clé révoquée est refusée quel que soit son âge, même si la clé est encore de confiance, sauf si `restore --allow-revoked-signer` nomme cette clé par son empreinte (journalisé) ; un nœud qui sauvegarde avec une clé révoquée produit quand même l'archive et le dit à chaque sauvegarde ; une entrée mal formée refuse la restauration et la vérification | vide |
| `PLUME_BACKUP_ESCROW_HOLDER` | **qui détient** l'identité privée de séquestre (texte libre : équipe, coffre, procédure) — cité par `restore`, `backup-verify` et `restore-drill status` quand une archive n'est pas restaurable ici ; vide = « non déclaré », jamais un nom inventé | vide |
| `PLUME_BACKUP_REQUIRE_ASYMMETRIC` | `1` = refuse le repli symétrique (déchiffrable par la machine) | `0` |

**Place disque et rétention**

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_RETENTION_DAYS` | âge au‑delà duquel les **événements** sont purgés — **et, à la même borne, leurs deux tables de pré‑agrégat** (`event_rollup`, `event_dim_rollup`). Le nom n'en annonce qu'une : les trois partent ensemble | `30` |
| `PLUME_SNAPSHOT_DAYS` | âge au‑delà duquel les **instantanés** sont purgés | `30` |
| `PLUME_ALERT_DAYS` | âge au‑delà duquel les **alertes DÉJÀ TRAITÉES** sont purgées. Une alerte jamais acquittée n'est **jamais** purgée par ce levier — c'est voulu, et le nom ne le porte pas | `90` |
| `PLUME_METRIC_DAYS` | âge au‑delà duquel le **pré‑agrégé des métriques** est purgé. **Ce levier ne touche PAS la table des métriques brutes** malgré son nom : celle‑ci est gouvernée par le levier suivant, et en HEURES | `90` |
| `PLUME_METRIC_RAW_HOURS` | âge — **en heures** — au‑delà duquel les **métriques brutes** sont purgées. C'est lui, et non `PLUME_METRIC_DAYS`, qui décide de la profondeur des courbes temps réel. Régler la rétention « des métriques » à quatre‑vingt‑dix jours sans toucher celui‑ci laisse les courbes s'arrêter à deux | `48` |
| `PLUME_RETENTION_PURGE_BATCH` | taille de LOT des purges de rétention. La purge supprime PAR LOTS de cette taille et **relâche le verrou d'écriture entre les lots**, pour qu'un premier passage sur un gros arriéré n'affame pas l'ingestion pendant toute sa durée. L'état final est le même qu'une suppression non bornée ; seule la granularité change. Borné à `[500, 200000]` | `10000` |
| `PLUME_AUTOVACUUM_INTERVAL` | secondes entre deux passes de *vacuum* incrémental ; `0` = désactivé. N'opère que sur une base en `auto_vacuum=INCREMENTAL`, mode que le schéma ne pose jamais : sur une base ordinaire la passe tourne à vide et le démon le dit au démarrage | `0` |
| `PLUME_VENTILATION_INTERVAL_S` | secondes entre deux relevés de la VENTILATION de la base — quel poste occupe quoi. `0` = aucun fil, donc aucune série. Le relevé parcourt TOUTES les pages : c'est le prix de savoir ce qui grossit | `3600` |
| `PLUME_DISK_WARN_PCT` | seuil d'alerte d'occupation disque | `80` |
| `PLUME_INGEST_MIN_FREE_MB` | plancher d'espace libre sous lequel l'ingestion s'arrête | `512` |
| `PLUME_COLD_TIER` / `PLUME_COLD_DIR` | tier froid Parquet, **opt‑in** (`1` pour l'activer) | vide |
| `PLUME_COLD_HOT_WINDOW_DAYS` | fenêtre gardée en base chaude avant bascule | `7` |

**Tenir dans le budget de 2 Gio** — les leviers qui bornent la mémoire et le temps d'une requête.

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_QUERY_CONCURRENCY` | requêtes simultanées (sémaphore partagé recherche + query) | `3` |
| `PLUME_QUERY_RESERVE_LIGHT` | jetons de `PLUME_QUERY_CONCURRENCY` RÉSERVÉS aux requêtes légères (budget automatique) : les requêtes lourdes (`interactive:true`, export, Pivot) passent d'abord par un couloir de N − r jetons et ne peuvent plus affamer l'API interactive ; borné à N − 1, sans effet si N = 1, `0` rend le comportement d'avant | `1` |
| `PLUME_PANEL_REFRESH_CONCURRENCY` | rafraîchissements ASYNC de panneaux simultanés — sémaphore **séparé** de `PLUME_QUERY_CONCURRENCY`, de sorte qu'un tableau de bord qui se rafraîchit ne prend jamais de permis à l'interactif. Saturé, le permis n'est PAS attendu : le cache périmé reste servi. Compte aussi comme **porteur** de mémoire SQLite (le budget se divise par le nombre de porteurs, cf. `PLUME_SQLITE_BUDGET_MB`) | `2` |
| `PLUME_QUERY_BUDGET_MS` | budget d'une requête avant abandon | `5000` |
| `PLUME_QUERY_MAX` | plafond de lignes rendues par `/api/query` (borné dur à `100000`) | `5000` |
| `PLUME_SEARCH_LIMIT` / `PLUME_SEARCH_MAX` | défaut et plafond de `/api/search` | `100` / `5000` |
| `PLUME_FTS_FIELDS` | `1` = indexe aussi les champs JSON en plein texte (vtable `event_fields_fts`, lue par `/api/search` seul — le chemin GXQL ne la consulte jamais). **Ce n'est PAS un levier de ce budget mémoire** : le banc ne mesure aucun surcoût de RAM pour cette capacité — sa seule paire comparable rend même une crête plus basse avec elle active, sans pour autant l'attribuer au drapeau (`docs/BENCHMARK.md`, levier L6). Son défaut à `0` tient à deux coûts RÉELS, l'un chiffré au banc et l'autre lu dans les sources : environ **un dixième de base en plus**, et surtout un **échange de confidentialité sur la sauvegarde** — cette vtable est *contentless*, forme que le plan de sauvegarde typé ne sait pas représenter, si bien que chaque cycle `--compress` bascule sur l'export historique qui **matérialise la base entière EN CLAIR** dans le staging le temps du cycle (cf. [`docs/CHIFFREMENT-COMPRESSION.md`](docs/CHIFFREMENT-COMPRESSION.fr.md)) | `0` |
| `PLUME_SQLITE_DEVERSEMENT` | `1` = autorise les tris à déverser sur disque. **Échange de confidentialité** : les temporaires SQLite ne sont **pas** chiffrés par SQLCipher | `0` |
| `PLUME_SQLITE_DEVERSEMENT_QUOTA_MO` | **borne le volume écrit en clair** quand `PLUME_SQLITE_DEVERSEMENT=1` : au‑delà, l'instruction en cours est ARRÊTÉE sans rendre de résultat. Ce qu'il borne exactement : **les octets que le PROCESSUS détient ouverts** sous le répertoire de déversement, relevés périodiquement. Ce qu'il **ne** borne **pas** : la requête fautive (l'instruction arrêtée est celle qui atteint le point de mesure, pas forcément celle qui a le plus écrit), la RAM, ni quoi que ce soit lorsque le déversement est à `0` (aucune mesure n'est armée). `0` = **aucune borne**. Sans effet si la mesure devient illisible : le refus cesse d'être opposable et la cause est journalisée | `1024` |
| `PLUME_SQLITE_BUDGET_MB` | budget mémoire du moteur | *(dérivé)* |
| `PLUME_SQLITE_PLAFOND_DUR` | `1` = le dépassement **refuse** la requête au lieu de la laisser filer | `1` |

**Débit et anti‑force‑brute**

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_RL_IP_MAX` / `PLUME_RL_AUTH_MAX` / `PLUME_RL_GLOBAL_MAX` | limitation de débit par IP, sur l'authentification, et globale | `1200` / `120` / `6000` |
| `PLUME_SHELL_OCTETS_IP_MAX` / `PLUME_SHELL_OCTETS_GLOBAL_MAX` | budget d'**octets** de la console servie sans identité (fenêtre de 10 s), par IP réelle et global — les plafonds ci-dessus comptent des requêtes et ont été dimensionnés quand un anonyme coûtait 12 octets ; depuis que l'écran de connexion exige de servir le shell, la même requête rend jusqu'à 167 542 octets et ~6,5 ms de `gzip`. Un 304 de revalidation ne porte aucun corps, donc ne consomme rien : la borne ne pèse que sur l'abus. `0` désactive un seau | `67108864` / `268435456` |
| `PLUME_AUTH_LOCK_THRESHOLD` | échecs avant verrouillage à *backoff* exponentiel | `10` |
| `PLUME_INGEST_MAX_EVENTS` / `PLUME_INGEST_MAX_BODY_MB` | bornes d'un lot d'ingestion | *(dérivé)* |

**Ce que l'agent installe** — cf. le tableau des collecteurs plus haut.

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_EXTRA_COLLECTORS` | liste de collecteurs à **installer sans activer** (`"journal auditd custom"`) | vide |
| `PLUME_WITH_MAIL` · `PLUME_WITH_YARA` · `PLUME_WITH_SYSLOG` · `PLUME_WITH_RESPONDER` · `PLUME_WITH_PORTSCAN` · `PLUME_WITH_PORTPROBE` · `PLUME_WITH_ORIGIN_DROP` · `PLUME_WITH_CLOUDFLARE` · `PLUME_WITH_CLOUDFLARE_HTTP` · `PLUME_WITH_MINIO_AUDIT` · `PLUME_WITH_ENGAGEMENT` | drapeaux d'installation des modules qui demandent un binaire ou une configuration à part (11 en tout) | `0` |
| `PLUME_INPUTS_DIR` | répertoire des *scripted inputs* | `/etc/plume/inputs.d` |
| `PLUME_CUSTOM_TIMEOUT` | borne de durée **par défaut** appliquée à chaque `CMD` de *scripted input*, en secondes. `0` = aucune borne. Un fichier `.input` peut la redéfinir par sa clé `TIMEOUT` | `45` |

**Réponse automatique** — coupée par défaut, et à raison : elle agit en root.

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_RESPONDER` | `1` = le moteur de réponse tourne | `0` |
| `PLUME_RESPONDER_APPLY` | `1` = il **applique** ; `0` = *dry‑run* qui journalise sans agir | `0` |
| `PLUME_RESPONDER_ALLOW` | chemin de la liste des **adresses à ne jamais bannir**, lue par le responder d'**agent** — voir l'avertissement sous le tableau | `/etc/plume/responder.allow` — **repli COMPILÉ dans `collectors/respond.sh`, employé seulement si la variable n'est pas posée**. Une installation d'agent NEUVE la pose, elle, à `/etc/plume/responder-ban-exempt.allow` (`bootstrap-agent.sh`) : les deux valeurs sont vraies, de deux objets différents. Le repli partage son chemin avec la liste de **services** du démon — d'où l'avertissement |
| `PLUME_STOP_SERVICE_ALLOW` | chemin de la liste des **services systemd autorisés** pour `stop_service`, lue par le **démon** — posez-la ailleurs si la machine est à la fois centrale et agent | `/etc/plume/responder.allow` |
| `PLUME_BAN_DURATION` | durée d'un bannissement **de repli** du responder d'agent : employée seulement quand le central ne sert pas la durée du ban (central en TSV, ou hôte sans `jq` ni `python3`), et le résultat remis le dit ; sinon la durée servie (`ban_ttl_s`) s'applique. Pour nft comme pour CrowdSec, `<n>s`, `m`, `h` ou `d` seulement, sur une seule ligne, et non nulle (`0s` est refusé : nft n’émet pas de timeout nul, le ban risquerait d’être sans fin) ; sinon le ban est `failed` et rien n’est posé | `4h` |
| `PLUME_CENTRAL_BAN_EXEMPT_FILE` | chemin de la liste des **adresses à ne jamais bannir** lue par le **démon** (`P4.7-c`) : une adresse par ligne, même strictesse que l'hôte (ni masque, ni zone, ni forme mappée, ni blancs) ; fichier absent = rien ; ligne illisible = ignorée, **comptée** et rendue au registre never-ban — le central ne désarme pas ses bans, l'hôte oui ; ses adresses rejoignent l'ensemble protégé et **déclarent** la liste (`P4.7-e`) ; lue au démarrage, relue au redémarrage | `/etc/plume/responder-ban-exempt.allow` |
| `PLUME_PROTECTED_IPS` / `PLUME_OPERATOR_IPS` | IP qu'aucune action ne peut bannir (ne vous enfermez pas dehors). **Tant que les deux sont vides — et la liste d'épargne du central aussi —, aucun `ban_ip` ne part** : le refus nomme les leviers (`P4.7-e`) | vide |
| `PLUME_RESPOND_BAN_WITHOUT_PROTECTED_LIST` | `1` = assumer de bannir SANS aucune adresse protégée déclarée (un central neuf n'en protège aucune de publique, donc aucun rebond d'administration) — un choix qui se pose, pas un défaut qui se tait | `0` |

> ⚠️ **`/etc/plume/responder.allow` a porté DEUX listes incompatibles.**
> L'installateur du central y sème une liste de **services systemd** autorisés pour `stop_service`, et
> c'est ainsi que le démon la lit. L'installateur d'agent semait le **même chemin** avec une liste
> d'**adresses à ne jamais bannir**, et c'est ainsi que le responder d'agent la lit. Les deux ne
> créent le fichier que s'il est absent : sur une machine qui est à la fois centrale et agent, le
> second héritait du contenu du premier.
> **Une installation d'agent neuve** sème désormais sa liste dans
> `/etc/plume/responder-ban-exempt.allow` — deux politiques, deux fichiers. **Une installation
> existante n'est pas touchée** (son `responder.conf` garde son chemin, qui peut rester le chemin
> partagé) : c'est pour elle, et pour tout fichier édité à la main, que les deux lecteurs rejettent
> ce qui n'est pas de leur politique.
> **Ce que ça coûtait, mesuré le 2026‑08‑27** : avec des noms de service dans ce fichier, le
> responder d'agent n'y trouvait **aucune** adresse épargnée, concluait « hors liste » et **posait le
> ban** — l'exploitant pouvait s'enfermer dehors depuis sa propre console, et rien ne s'en plaignait.
> **Ce qui se passe maintenant** : chaque lecteur **rejette** un contenu qui n'est pas de sa
> politique au lieu de l'ignorer. Le responder d'agent **refuse tout ban** (*fail‑closed*, cause
> `forme_inconnue`, remontée au central sur l'action) tant que la liste porte autre chose que des
> adresses ; le démon **bloque** `stop_service` en **nommant** l'autre politique au lieu d'annoncer
> « ce service n'est pas dans l'allowlist ».
>
> ⚠️ **Les deux lecteurs n'ont pas le même critère d'adresse — et ce paragraphe l'a promis à tort.**
> Il y a **deux textes** et il ne peut pas y en avoir un seul : `is_ip` (ERE POSIX, dans
> `collectors/respond.sh`) et `ressemble_a_une_adresse` (Rust, dans le démon) ; aucun littéral n'est
> partageable entre un script shell et un binaire. **Mesuré le 2026‑08‑28** : le lecteur du démon
> exigeait un **point**, si bien qu'une liste d'épargne écrite en IPv6 hexadécimale pure
> (`2001:db8::1`, `::1`, `fe80::1`) — que le responder d'agent lit et applique parfaitement — tombait
> chez lui dans la liste des **noms de service autorisés** pour `stop_service`, **sans un mot**.
> **Ce qui est garanti depuis, et rien de plus** : le classificateur du démon reconnaît strictement
> **plus** de formes que celui de l'agent, donc **aucune ligne n'est retenue par les deux lecteurs**.
> Une même ligne peut être **refusée des deux côtés** — `::ffff:203.0.113.7`, `fe80::1%eth0`,
> `2001:db8::/32` : le démon refuse la liste, l'agent refuse tout ban sur son hôte. Les deux le
> **disent** ; c'est ce silence à deux qui était le défaut, pas la différence de largeur.
> **Ce que l'agent REFUSE — et un seul refus désarme le bannissement de cet hôte** jusqu'à ce que la
> ligne parte : masque, zone (`%eth0`), forme IPv4‑mappée, commentaire indenté, ligne de blancs,
> espace de fin, fins de ligne CRLF. C'est *fail‑closed*, donc protecteur, et c'est **borné** : les
> plages réservées et l'hôte central restent protégés par ailleurs, seul le ban d'une IP **publique**
> est suspendu. **Ce qu'il accepte** : l'IPv4 pointée et la forme hexadécimale à deux‑points — et
> **plus que cela**, ce qui a été écrit ici « exhaustivement » à tort le 2026‑08‑28 : `is_ip` teste
> une **forme**, pas une adresse, et accepte donc aussi `999.999.999.999`, `01.02.03.04`, `ab:cd`,
> `dead:beef`, `::`, `cafe:` (mesuré en exécutant le prédicat extrait du script livré). Une telle
> ligne est **lisible** — elle ne désarme rien — et n'épargne rien : c'est un commentaire déguisé.
> **Et l'épargne elle‑même est une égalité d'octets** (`grep -qxF`) : `2001:0db8:0000:…:0001`
> n'épargne pas `2001:db8::1`, et `2001:DB8::1` non plus. Copiez la chaîne telle que l'alerte
> l'affiche.
> **La promesse n'est plus tenue par une phrase, elle est mesurée** : `collectors/predicat-adresse.corpus`
> est rejoué ligne par ligne **sur les deux lecteurs** — la colonne shell par
> `.github/scripts/check_enforcer_lists_fail_closed.py`, qui **extrait `is_ip` du script livré et
> l'exécute**, la colonne Rust par `daemon/src/tests/allowlist_du_responder.rs`. Aucun des deux ne
> prouve seul : c'est le fichier partagé qui les relie, et les deux refusent de conclure s'il manque.
> **Et pas seulement sur ces 30 lignes** — un corpus reste un échantillon, et une clause ajoutée
> demain à `is_ip` sur une forme absente aurait cassé la propriété sans faire rougir personne. Elle
> est donc **décomposée en deux moitiés balayées**, reliées par une borne structurelle publiée dans
> l'en‑tête du corpus : côté agent, « tout ce que `is_ip` accepte satisfait la borne », balayé sur un
> alphabet **dérivé de la ligne `is_ip` elle‑même** (on n'élargit pas un ERE sans écrire les
> caractères qu'on y admet) ; côté démon, « tout ce qui satisfait la borne est refusé », balayé sur
> toutes les chaînes de ≤ 4 caractères d'un alphabet à un représentant par classe. **Limites
> écrites** : la borne est écrite deux fois (une par langage), les longueurs sont bornées, et une
> clause qui n'introduirait aucun caractère littéral (une classe POSIX nommée) échapperait encore.
> ⚠️ **Une IPv6 ne peut toujours pas être bannie**, et c'est délibéré ici : le prédicat qui décide de
> ce qui part vers `nft`/`cscli`/`fail2ban` (`cible_de_ban_acceptee`) reste **IPv4 (v1)**, inchangé
> clause pour clause. Plume **ingère** et **alerte** sur une `src_ip` IPv6 ; il ne l'auto‑bannit pas.
> **Y compris quand la ligne fautive est la dernière et que le fichier ne se termine pas par un saut
> de ligne** — et ce n'était pas le cas avant le 2026‑08‑27. `while read` n'exécute pas son corps
> sur une ligne non terminée : une liste valant exactement `nginx.service` **sans** `\n` passait pour
> bien formée et **le ban partait** (mesuré : `nft add element …` posé, remonté au central en
> `done`), alors que le **même** contenu **avec** son `\n` était refusé. Le versant démon n'avait pas
> ce trou (`lines()` rend la dernière ligne partielle) : les deux lecteurs promettaient le même
> critère et un seul le tenait — **et cette phrase-là ne vaut que pour le saut de ligne final** ; sur
> le critère d'adresse lui-même, voir l'avertissement ci-dessus.
> **Pour tenir les deux politiques sur une même machine**, donnez un chemin propre à l'une des deux :
> `PLUME_STOP_SERVICE_ALLOW` (démon) ou `PLUME_RESPONDER_ALLOW` (agent).
> ✅ **`P4.7-c` FERMÉE le 2026-09-10 : le démon lit sa propre liste d'épargne** — `PLUME_CENTRAL_BAN_EXEMPT_FILE`, dont le défaut est le fichier au nom distinct que l'installateur d'agent sème ; ses adresses rejoignent l'ensemble protégé que consultent la création, l'approbation, les playbooks, le responder du central et le ban HTTP à la main, et le refus **nomme l'épargne et son fichier**. Ce qui reste hors : la distribution aux agents ne revalide rien, un blocage déjà posé ne se lève que par `unban_ip`, et le démon ne relit le fichier qu'au redémarrage. Ce qui suit est l'histoire du trou, gardée telle quelle.
>
> ⚠️ **Et la liste d'épargne ne protégeait que du côté AGENT — `P4.7-c`, jusqu'au 2026-09-10.** Le responder du
> **central** (`respond_run`) ne consultait **aucune** liste d'épargne : re‑mesuré le 2026‑08‑28,
> `PLUME_RESPONDER_ALLOW` n'apparaît dans le démon que dans des commentaires. Sur une machine à la
> fois centrale et agent, une action `ban_ip` non ciblée est réclamée par le démon (timer 20 s)
> **avant** que `collectors/respond.sh` ne la voie : le ban part sans que la liste d'épargne ait été
> ouverte. De ce côté‑là, **seules les plages réservées EN DUR protègent par défaut** : `PLUME_PROTECTED_IPS` et `PLUME_OPERATOR_IPS` ont pour valeur par défaut la chaîne VIDE et aucun
> installateur ne les sème, si bien qu'aucune adresse publique — donc aucun rebond
> d'administration réel — n'est protégée tant que l'exploitant n'a pas édité sa configuration.
> La rédaction précédente nommait « l'opérateur et la passerelle » parmi les protections : **c'était faux par défaut**, et corrigé le 2026-08-28. **Depuis le 2026-09-09 (`P4.7-e`), le démon REFUSE tout `ban_ip` tant qu'aucune adresse protégée n'est déclarée** — le refus nomme les deux leviers et l'assomption `PLUME_RESPOND_BAN_WITHOUT_PROTECTED_LIST=1` ; un défaut vide ne se tait plus. **La raison écrite ici jusqu'au 2026-09-03
> était fausse, et c'est une mesure qui l'a dite** : on lisait que le défaut des deux chemins étant
> le même fichier, un lecteur d'épargne calqué sur celui de l'agent refuserait **tout** ban sur
> toute installation centrale existante. La prémisse est vraie, la **conclusion ne l'est pas** — le
> fichier que l'installateur sème ne porte que des commentaires en colonne zéro, et le prédicat de
> l'agent y rend la branche qui **bannit** : le comportement par défaut serait donc INCHANGÉ, et un
> témoin du dépôt mesure déjà exactement ce contenu. Mieux : l'installateur d'agent pose
> `PLUME_RESPONDER_ALLOW` sur un fichier au **nom distinct** (`responder-ban-exempt.allow`), qu'il
> crée et documente — un lecteur central dont le défaut serait ce nom-là n'ouvrirait jamais la liste
> d'arrêts de service, et sur une installation antérieure il lirait un fichier absent, donc aucune
> protection : exactement le comportement historique. **Le geste manquant existe donc, mal placé.**
> Ce qui bloque réellement est ailleurs et plus dur : `PLUME_RESPONDER_ALLOW` n'est posée que dans
> l'environnement de l'unité d'**agent**, tandis que l'unité du responder **central** charge une
> autre configuration, qui ne porte ce levier dans aucun installateur ni manifeste.
> ⚠️ **Une ligne CIDR est désormais refusée** — `203.0.113.0/24` **comme** `2001:db8::/32` : la
> recherche s'est toujours faite par **égalité de ligne**, donc un masque n'a **jamais** épargné
> personne — il laissait le ban partir en silence. Écrivez une adresse par ligne, ou employez
> `PLUME_PROTECTED_IPS`. Les deux lecteurs refusent le masque, mais **pas au même endroit** : l'agent
> le classe `forme_inconnue` et désarme tout ban ; le démon en lit la **tête** (`2001:db8::`) et
> refuse la liste — c'est aussi ce qu'il fait d'une zone `%eth0`.

**Confidentialité des capteurs mail et syslog** — posés sur l'agent (`/etc/plume/mail.conf`,
`/etc/plume/syslog.conf`) ; détail dans [`deploy/MAIL.md`](deploy/MAIL.fr.md) et
[`deploy/SYSLOG.md`](deploy/SYSLOG.fr.md).

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_MAIL_EMIT_SUBJECT` | `1` = `plume-collector-mail` émet l'objet d'un courriel signalé, tronqué à 80 caractères. Absent, vide ou `0` : l'objet n'est pas émis (`[objet non emis]`), et toute autre valeur arrête le passage. Quoi qu'il vaille, une URL sort sans sa requête ni son fragment, et l'expéditeur sort sous la forme `*@domaine` | non posé (objet non émis) |
| `PLUME_SYSLOG_ALLOW` | liste d'autorisation de `plume-collector-syslog` (CIDR ou IP séparés par des virgules ; toute source s'écrit `0.0.0.0/0,::/0`). Vide alors qu'une écoute sort de la boucle locale : le récepteur **refuse de démarrer** (code 2, `collector-syslog: ARRET. PLUME_SYSLOG_ALLOW est vide et le recepteur ecoute HORS de la boucle locale (…)`). Posée et illisible : refus de démarrer aussi | vide |
| `PLUME_SYSLOG_UDP` | écoute UDP du récepteur syslog. Absente : `0.0.0.0:514` (donc refus sans `PLUME_SYSLOG_ALLOW`) ; posée vide : transport coupé. `bootstrap-agent.sh` écrit `127.0.0.1:514` | `0.0.0.0:514` |
| `PLUME_SYSLOG_TCP` | écoute TCP, même lecture que `PLUME_SYSLOG_UDP` | `0.0.0.0:514` |

**Démonstration**

| Variable | Effet | Défaut |
|---|---|---|
| `PLUME_DEMO` | `1` = peuple une instance neuve de données d'exemple sur 24 h | non posé |
| `PLUME_PUBLIC_DEMO` | `1` = accès **anonyme en lecture seule**. À n'employer que sur une instance isolée et jetable | `0` |

**Le reste** — SSO (`PLUME_SSO_*`), Vault (`PLUME_VAULT_*`), ClickHouse (`PLUME_CLICKHOUSE_*`),
notifications (`PLUME_NOTIFY_*`), IA (`PLUME_AI_*`), score de risque (`PLUME_RISK_*`), *rollups*
(`PLUME_ROLLUP_*`), et les réglages propres à chaque collecteur (`PLUME_MAIL_*`, `PLUME_WEB_*`,
`PLUME_YARA_*`, `PLUME_CF_*`, `PLUME_MINIO_*`, `PLUME_SYSLOG_*`, `PLUME_ENGAGEMENT_*`…) se dérivent
avec les commandes ci‑dessus. Beaucoup n'ont **pas d'autre documentation que le code qui les lit** :
c'est un manque connu, nommé, et pas un oubli.

## Architecture (en bref)
```
  agents (sh + systemd, OFF by default)          central (1 Rust binary)
  ┌────────────────────────────────┐  POST /api/ingest  ┌──────────────────────────┐
  │ resources / integrity / journal│  ───── token ────► │ axum + rusqlite (SQLite) │
  │ conntrack / auditd / suricata  │                    │  ingest + retention      │
  │ kube-state / pod-logs / …      │  HEC / http_pull   │  GXQL + FTS5 · detection │
  │ (auto-disable if tool absent)  │  ◄── /api/actions ─│  TI · RBA · ATT&CK · PWA │
  └────────────────────────────────┘  (responder pull)  └──────────────────────────┘
                                  Forge findings ─► /api/ingest ─► correlate by ATT&CK (purple)
```

## Sécurité (intégrée)
- **Authentification** : argon2id (+bcrypt) + **RBAC** (viewer/editor/admin) ; tokens d'agent **liés à l'hôte** ; vérification du `Host` (anti‑rebinding) ; en‑têtes + rate‑limit par IP.
- **Ban IP natif** : une adresse bannie prend un 403 sur **toutes** les routes d'un coup — UI, API, ingestion, fichiers statiques — *avant* la vérification d'hôte et l'authentification ; derrière un proxy ou un CDN, le blocage porte sur l'**IP réelle du client**, jamais sur celle du proxy. **Réversible** sans redémarrage (TTL ou retrait), avec une **valve de récupération** pour l'opérateur qui se bannirait lui-même, et une banlist **bornée en mémoire** dont le plafond et la saturation sont publiés en métrique.
- **Base de données** : les requêtes de l'API sont **en lecture seule**, validées, à budget temps. Le SQL brut est réservé aux admins ; un autorisateur refuse les colonnes de mot de passe/token, même aux admins.
- **Réponse** : les actions sont **déléguées** aux exécuteurs, en **dry‑run par défaut** + approbation + liste blanche + **ledger en chaîne de hachage** (vérifiable par `plume-daemon verify` ; voir la réserve sur l'épinglage de clé dans ARCHITECTURE §14).
- **Au repos** : chiffrement **SQLCipher par tenant**, actif d'office sur une base neuve (clé engendrée, à mettre à l'abri). **Conteneur** : non‑root, rootfs en lecture seule, `no‑new‑privileges`, capabilities supprimées, NetworkPolicy d'egress.

## Licence et modèle
Plume est **100 % open source** sous **[AGPL‑3.0](LICENSE)** — **tout le produit**, sans édition payante, sans
fonction bridée et sans autre licence proposée à côté. Son pendant offensif **[Forge](https://github.com/guatxlabs/forge)**
suit le même modèle. « Ouvert » ne veut pas dire « sans règles » : l'AGPL est un **copyleft fort**, avec des
**obligations** à respecter (voir [`LICENSE`](LICENSE), qui seul fait foi).

- **Le cœur** — toujours présent : le **SOC complet** — ingestion, GXQL, détection (règles · Sigma · couverture
  ATT&CK), threat‑intel, RBA, cases, réponse, gouvernance du ledger, connecteurs bring‑your‑own‑vendor, la boucle
  purple et le Mode Engagement. Tout le nécessaire pour exploiter Plume en solo, en équipe, ou dans vos propres
  opérations.
- **Les modules avancés** — **ouverts eux aussi**, séparables et **désactivés par défaut** : la couche
  **échelle / équipe / stockage** — multi‑tenant/MSSP (une base et une clé par tenant, provisioning SCIM), tier
  froid colonnaire, magasins ClickHouse et DuckDB, annuaire LDAP, SAML, avis IA. Laissés éteints, le build par
  défaut est **identique octet pour octet** au cœur.
- **Les obligations de l'AGPL** : si vous exploitez une version modifiée comme **service réseau**, vous devez
  offrir à ses utilisateurs le **code source complet correspondant** (§13) ; toute œuvre dérivée distribuée reste
  sous AGPL ; les mentions de licence et de copyright sont préservées.

**Principe** : l'ensemble du SOC reste ouvert et auditable — c'est là la crédibilité d'un produit de sécurité.
L'offre commerciale de GuatX autour de Plume porte sur des **prestations de service** (accompagnement au
déploiement, support, hébergement managé), jamais sur une licence du code.
Détail : [`ADVANCED_MODULES.md`](ADVANCED_MODULES.fr.md).

## Statut
Projet open‑source actif — **par [GuatX](https://github.com/guatxlabs)**. Détection, threat‑intel, RBA,
multi‑hôtes, boucle purple. Pas encore de release taguée ; à utiliser avec précaution. Contributions et issues bienvenues.
Où en est chaque chantier : l'[index des chantiers](docs/ROADMAP.md), tenu en français, et son
[résumé anglais par phase](docs/ROADMAP-SUMMARY.md).
