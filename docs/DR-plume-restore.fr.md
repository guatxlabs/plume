# DR — Restauration des backups Plume (SQLCipher)

[English](DR-plume-restore.md) | [Français](DR-plume-restore.fr.md)

Ce runbook couvre la restauration d'un backup Plume `plume-<TS>.db.age` (enveloppe
`age(zstd(…))`) depuis votre stockage objet (`<votre-bucket>/plume/`), et les **deux
modes** de chiffrement de backup proposés par le produit.

## D'abord : quel backup avez-vous ? Le produit en écrit DEUX formats différents

Ne suivez pas ce runbook avant d'avoir identifié le format entre vos mains — ils ne se restaurent pas
de la même façon.

| Produit par | Nom du fichier | Format | Restauration |
|---|---|---|---|
| **Scheduler natif in‑daemon** (`PLUME_BACKUP_INTERVAL` > 0 — activé par le `docker-compose.yml` et `deploy/k3s.yaml` livrés) | `plume-<TS>.db.age` | enveloppe `age(zstd(…))` — pour la CHARGE qu'elle contient, voir « quelle charge dans le `.age` ? » plus bas | **ce runbook** (`plume-daemon restore`) |
| **Timer hôte** `plume-backup.timer` (installé par `bootstrap.sh`, quotidien 04:00) | `plume-<TS>.db` | **copie SQLite compacte** (`VACUUM INTO`), *chiffrée SQLCipher si et seulement si la base l'était* — **jamais** d'enveloppe age | *voir ci‑dessous*, pas `restore` |

**Restaurer une copie du timer hôte** (`.db`, sans `.age`) : c'est un fichier SQLite ordinaire, donc
la restauration est une **copie de fichier**, daemon arrêté — n'utilisez pas `plume-daemon restore`,
qui attend une enveloppe age.

```sh
sudo systemctl stop plume-daemon
sudo install -o soc -g soc -m 0600 /var/lib/plume/backups/plume-<TS>.db /var/lib/plume/db/soc.db
sudo rm -f /var/lib/plume/db/soc.db-wal /var/lib/plume/db/soc.db-shm   # WAL de l'ancienne base
sudo systemctl start plume-daemon
```
La copie n'est lisible qu'avec la **même clé SQLCipher** que la base d'origine : si vous aviez posé
`PLUME_DB_KEY`/`PLUME_DB_KEY_FILE`, il faut la même valeur au redémarrage. Si la base était **en
clair**, cette copie est **en clair** — traitez-la comme la base elle‑même.

**Sink local vs stockage objet.** Le scheduler natif écrit par défaut dans un **répertoire local**
(`PLUME_BACKUP_DEST`, défaut `<dir(PLUME_DB)>/backups`) : les `mc cp` de ce runbook ne s'appliquent
qu'à un déploiement qui pousse ensuite vers un stockage objet. Le sink `s3://` natif **n'est pas
implémenté** — le daemon le **refuse explicitement** et se désactive plutôt que d'écrire un faux
backup local. **Un backup qui reste sur le même volume que la base ne protège que de la corruption
logique, pas de la perte du volume** : copiez-le hors de la machine.

## Ensuite : quelle CHARGE dans le `.age` ? (reconnue au marqueur, jamais au nom du fichier)

Distinction **indépendante** de la précédente : celle du dessus dit *quel outil* a produit l'artefact,
celle-ci dit *ce qu'il y a dedans*. Deux charges différentes voyagent sous la même enveloppe et sous le
**même nom de fichier** `plume-<TS>.db.age` — il n'existe **aucun suffixe, aucune convention de nom** qui
les distingue. C'est le **marqueur en tête de la charge décompressée** qui tranche, et
`plume-daemon restore` le lit tout seul : **vous n'avez ni à savoir lequel vous tenez, ni à passer
d'option.**

| Marqueur en tête de charge | Ce que c'est | D'où il vient |
|---|---|---|
| `PLUMEDUMP1\n` | **dump typé streaming** (DDL + lignes) — le **défaut** | sauvegarde qui n'écrit **aucun fichier en clair sur disque** |
| `SQLite format 3\0` | **copie SQLite complète en clair** | chemin **historique** : sauvegardes antérieures au streaming, schémas hors de son périmètre (FTS5 *contentless*), ou `PLUME_BACKUP_FORCE_PLAINTEXT_EXPORT=1` |

Pour lire le marqueur à la main, si vous voulez savoir avant de restaurer :

```sh
age -d -p < plume-<TS>.db.age | zstd -d | head -c 16 | xxd    # mode passphrase
# -> "PLUMEDUMP1."      = dump typé
# -> "SQLite format 3." = copie SQLite complète
```

Conséquences pratiques, à connaître **avant** un DR chronométré :

- **Les sauvegardes déjà en séquestre restent restaurables** — aucune migration, aucune conversion, le
  basculement du défaut ne périme rien.
- Le dump typé **n'emporte ni les index ni les tables shadow FTS5** : ils sont **reconstruits** à la
  restauration. Le `.age` est donc nettement plus petit (mesuré : **×2,4** sur une base de test au schéma
  réel ; l'écart grandit avec la masse d'index — index + FTS pesaient **43 %** du fichier de production
  le 2026-08-08).
- **En contrepartie, la restauration est plus longue** — et l'ampleur dépend de la charge de la machine,
  parce que reconstruire index et FTS est du **CPU pur**. Mesuré sur la même base : **+12 %** machine au
  repos, **+138 %** machine chargée. **Provisionnez dans le RTO un facteur pouvant approcher 2,5×**, et
  restaurez sur une machine peu chargée si le temps compte. L'ordre, lui, ne s'inverse jamais.

## Le tier froid : ce qu'une restauration du backup chaud ne rend PAS

Depuis l'aging Phase 2 (`daemon/src/cold_store/aging.rs`), une journée scellée en Parquet voit ses
lignes `event` **supprimées de la base chaude**. La base chaude ne porte donc plus que la fenêtre
`PLUME_COLD_HOT_WINDOW_DAYS` (**7 jours** par défaut) ; le reste de la rétention
(`PLUME_COLD_RETENTION_DAYS=365`) vit **uniquement** sous `PLUME_COLD_DIR=/data/cold`.

**Il n'y a pas de perte de données.** Les fichiers-jour froids sont mis à l'abri par le démon lui-même
(`P7.20-f`) : après chaque cycle du planificateur natif (`PLUME_BACKUP_INTERVAL` — conteneur et cluster) et
par `plume-backup.timer` en mode hôte (`plume-daemon cold-escrow <destination>`), en copie verbatim
incrémentale sous `<destination de sauvegarde>/cold/<tenant>/<env>/<AAAA-MM-JJ>-<NNNN>.parquet` — ce qui
expédie la destination expédie aussi les jours froids. `cold-backup-plan` reste la forme pour un exécutant
externe : il n'écrit rien, mais il prend brièvement le verrou d'écriture de la base quand il voit un fichier
froid sans ligne `cold_seal` ; s'il ne peut pas le prendre (accès en lecture seule, base occupée), il dit le
relevé « NON fait » au lieu d'un compte. Ils sont déjà zstd+age-chiffrés et immuables : aucun re-wrap,
aucun clair. Avec une
destination OBJET (`s3://`, fonctionnalité `s3_backup`), chaque copie est ensuite déposée sous sa clé et
confirmée par relecture ; une copie sans dépôt confirmé est retirée de la zone de préparation et rejouée
au cycle suivant (`P7.20-m`).

**Ce qu'il faut en retenir pour un DR :**

1. Restaurer `plume-<TS>.db.age` seul rend un SOC **fonctionnel mais amputé** : la recherche répondra,
   et ne verra que les 7 derniers jours. Un incident daté d'il y a trois semaines sera **absent sans le
   moindre message d'erreur**.
2. Une restauration complète a **deux composants** : le `.db.age` chaud **et** l'arborescence `cold/` de
   la même destination de sauvegarde, remise sous `PLUME_COLD_DIR` avant le démarrage du daemon.
3. **L'ordre compte** : déposer les fichiers-jour froids *avant* le premier boot. Le daemon lit
   `cold_seal` dans la base restaurée, et cet index est la seule autorité sur le tier froid : un jour
   scellé dont le fichier Parquet est absent fait échouer toute lecture des événements de ce jour (la
   lecture froide est refusée, jamais servie sans le fichier — ce n'est pas une erreur de boot), et un
   fichier qu'aucune ligne `cold_seal` ne désigne n'est jamais lu. Un agrégat servi par le pré-agrégé
   froid (`cold_rollup`, tenu dans la base chaude) n'ouvre aucun fichier : il répond même quand le
   fichier du jour manque. Le plan d'escrow dit les deux écarts à chaque cycle de sauvegarde
   (`cold-escrow`, `cold-backup-plan`, journal du planificateur natif) : « jour-file(s) scellé(s) …
   absent(s) du disque » et « fichier(s) froid(s) présent(s) sans ligne cold_seal ». Le second est attendu quand l'archive chaude est plus ancienne que le dernier
   scellement : ces jours sont encore dans la base chaude restaurée et le vieillissement les scelle de
   nouveau. Préférer l'archive chaude la plus récente, qui désigne le plus de jours froids.
   Quand le vieillissement écrit de nouveau un tel jour, le fichier remis sous le même nom n'est jamais
   écrasé : le daemon le renomme sur place avec le suffixe `.mis-de-cote-<n>`, le dit au journal
   `[cold]`, et le plan d'escrow le compte à chaque cycle (« fichier(s) froid(s) mis de côté »). Chaque
   fichier mis de côté prend le premier `<n>` libre, en partant de 0 et en comblant le trou laissé par
   un fichier retiré, aucun n'en remplace un autre ; un arrêt du daemon
   entre une publication et sa ligne en laisse aussi un, un par arrêt. Les fichiers mis de côté sont
   ensuite dédoublonnés par contenu. Une fois publié le dernier fichier d'un jour, chaque transaction
   de publication validée et l'écrivain partagé relâché, et avant la fin de la phase d'écriture de ce
   jour, une passe compare les fichiers mis de côté de chacun de ses jours-files : un fichier dont le
   contenu déchiffré est identique, octet pour octet et jusqu'à la fin des deux, à celui d'un fichier
   mis de côté de plus petit `<n>` est retiré et le plus petit `<n>` reste ; un fichier identique au
   jour-file scellé (une ligne `cold_seal` le désigne et son condensé concorde avec elle) est retiré et
   le fichier scellé reste, jamais retiré, renommé ni écrit par la passe. Après la passe, il reste un
   fichier mis de côté par contenu distinct de celui du jour-file scellé, aucun quand tous ont son
   contenu. Un fichier n'est retiré qu'une fois le fichier gardé synchronisé et les deux fichiers,
   relus par leur chemin, encore au même périphérique, inœud, taille et ctime à la nanoseconde que les
   descripteurs qui ont été déchiffrés ; le répertoire est ensuite synchronisé. Chaque retrait est dit
   au journal `[cold]` avec le nom gardé, et le cycle d'escrow suivant du planificateur natif le compte
   (« doublon(s) retiré(s) »). Tout doute garde les deux fichiers : relevé refusé, fichier illisible,
   autre clé, facteur scrypt au-dessus du plafond, lecture coupée, autre longueur, un octet différent,
   lien ou fichier non régulier, nom qui commence seulement comme un nom de mise de côté, fichier gardé
   non synchronisé, identité changée ; un fichier apparu pendant la passe attend la suivante. Rien
   n'attend pendant une comparaison : la passe ne prend le verrou de l'écrivain que pour relire les
   lignes du jour, jamais pendant un déchiffrement, et n'ouvre aucune transaction. Son coût : chaque
   comparaison ouvre les deux fichiers (une dérivation de clé scrypt chacun) et les déchiffre en flux,
   un tampon de chaque côté, jusqu'au premier écart, en entier quand ils sont égaux ; pour un jour-file
   qui a k fichiers mis de côté, au plus k(k-1)/2 comparaisons entre eux et k contre le fichier scellé,
   relu une fois de plus pour son condensé. Un jour sans fichier mis de côté coûte un relevé du
   répertoire de son environnement. Un arrêt du daemon pendant la passe ne perd rien : les deux
   fichiers restent, ou le fichier gardé seul, jamais aucun ; la phase d'écriture du jour n'est pas
   validée, la reprise rejoue donc la passe. La passe ne tourne que pendant que le vieillissement écrit
   un jour : un fichier mis de côté d'un jour dont la phase d'écriture était déjà validée n'est pas
   revisité. Un fichier mis de côté n'est jamais servi par une lecture (seule cette passe le déchiffre)
   ni copié vers la destination. L'exploitant garde celui qui reste si une enquête en a besoin (il reste
   chiffré sous la clé du tenant), sinon le retire une fois le jour scellé de nouveau.
4. **Le binaire doit porter la feature.** Un `plume-daemon` construit sans `--features cold_tier` ignore
   `/data/cold` et déclare quand même les variables `PLUME_COLD_*` — c'est le défaut `P4.5-a`, resté trois
   jours en production. **Contrôle, et c'est le binaire lui-même qui répond** — à jouer AVANT de déposer
   les fichiers-jour, faute de quoi ils seraient ignorés en silence :
   ```sh
   plume-daemon --help | grep cold-backup-plan     # hôte ; en conteneur : docker run --rm <image> --help | grep …
   # ligne d'aide normale        -> la feature est là
   # ligne portant INDISPONIBLE  -> bâti sans --features cold_tier
   ```
   L'image livrée est bâtie `ldap,cold_tier` (`ARG PLUME_FEATURES`, `Dockerfile`) ; **la recette hôte, elle,
   compile nu** — un central installé par `bootstrap.sh` n'a donc pas le tier froid par défaut, et
   `bootstrap.sh` le **mesure** en fin d'installation (verdict `>> Capacités optionnelles`), en refusant de
   conclure plutôt qu'en annonçant une capacité non prouvée. *Ce dépôt ne livre **aucune** garde côté
   déploiement qui comparerait les features du binaire à ce que le manifeste déclare : la vérification
   ci-dessus est un **geste**, et l'incohérence binaire/manifeste de `P4.5-a` reste possible.*
5. **Ce que le restore-test quotidien prouve, et ce qu'il ne prouve pas.** Il vérifie structurellement le
   **dernier backup chaud** et refuse de conclure s'il est plus vieux que 3× la cadence observée. Il
   **compte** les fichiers-jour froids de l'escrow et les nomme, mais **ne les vérifie pas** : quand il y
   en a, son verdict est `SUCCES PARTIEL — PORTEE : base CHAUDE seule`. La vérification des deux étages
   reste un **drill DR hors-cluster** avec l'identité age d'escrow.
   Depuis le 2026-09-09 (`P8.10-l`), `restore`, `backup-verify` et `restore-drill status` le **disent en
   situation** : « CETTE SAUVEGARDE NE PEUT PAS ÊTRE RESTAURÉE ICI … détenteur : … » — le détenteur est
   le texte de `PLUME_BACKUP_ESCROW_HOLDER` (équipe, coffre, procédure) ; vide, il est dit « NON DÉCLARÉ »,
   jamais inventé. Mesuré en production le 2026-09-09 : `restore-drill status` rend « jamais » (code 3) —
   aucun exercice de restauration n'a encore été enregistré, donc aucune archive de séquestre n'a été
   prouvée restaurable ; c'est un geste de l'exploitant, avec l'identité qu'il détient.

**État mesuré le 2026-08-08 sur l'installation de référence** : tous les fichiers-jour présents sur le
disque étaient **séquestrés** (témoin positif : les objets sous le préfixe `plume/` les couvrent tous ;
témoin négatif : 0 sous un préfixe inexistant), sur plus d'un mois de profondeur.

## Deux modes de chiffrement de backup

| Mode | En-tête age | Déchiffré avec | Où vit la clé de lecture | Vérif automatisée in-cluster |
|---|---|---|---|---|
| **Mode passphrase** (défaut) | stanza `scrypt` | passphrase = **clé SQLCipher** (`PLUME_DB_KEY`) | là où vit déjà `PLUME_DB_KEY` | **complète** (déchiffre + ouvre) |
| **Mode destinataire age** (`PLUME_BACKUP_AGE_RECIPIENT`) | stanza `X25519` | **identité age PRIVÉE** (`AGE-SECRET-KEY-1…`) | **escrow hors-cluster uniquement** (jamais un Secret k8s) | **structurelle seule** |

Le **mode destinataire** découple la lecture des backups de la clé de la base : la clé qui déchiffre
l'historique n'est plus présente là où tourne le daemon. C'est le mode recommandé dès que vous pouvez
tenir un escrow hors-ligne.

- `plume-daemon backup-verify <obj>` affiche `kind=Symmetric|Asymmetric` : c'est la façon fiable de
  savoir avec quel mode un objet donné a été produit (le mode peut changer au cours de la vie d'un
  déploiement).
- `plume-daemon restore` **auto-détecte** : il présente à age **les deux** identités (passphrase +
  identité privée si fournie) et age apparie selon le stanza de l'en-tête. Aucune option à choisir
  manuellement.

### Le facteur de travail scrypt du mode passphrase (à lire AVANT un DR sur une vieille archive)

Depuis le **2026-08-09** (P8.6-b) plume écrit un facteur **FIXE**, `log_n = 12` → **4 194 304 octets**
de tampon, et accepte à la lecture jusqu'à **`log_n = 20` → 1 073 741 824 octets**.

**Avant cette date, `age` choisissait ce facteur par un étalonnage au chronomètre à chaque
sauvegarde.** Mesuré le 2026-08-09 sur une machine 12 cœurs, trois appels de suite : `13, 14, 14` en
binaire *debug* mais **`19, 19, 20` en *release*** — soit **512 Mio à 1 Gio** de RAM réclamés par le
seul KDF, sous un budget de 2 Gio, et tirés au sort d'une sauvegarde à l'autre.

Ce que ça change pour un DR :

- **Vos archives symétriques d'avant le 2026-08-09 restent restaurables** — le plafond de 20 est
  précisément dimensionné pour elles — mais la restauration **allouera jusqu'à 1 Gio** le temps du
  KDF. Prévoyez la RAM sur la machine de restauration.
- Un `.age` exigeant **plus** de `log_n = 20` est **refusé**, et le refus le dit : facteur exigé,
  octets exigés, plafond, octets du plafond, et le fait que **la passphrase n'est pas en cause**.
  Recours : déchiffrer hors-ligne avec l'outil `age` sur une machine dotée de la RAM, puis
  re-sauvegarder avec la version courante.
- Le refus symétrique était auparavant **fonction de la machine de restauration** : `age` plafonnait
  à `target_scrypt_work_factor() + 4`, recalculé au chrono là où l'on déchiffre. Mesuré : une archive
  à `log_n = 19` était **REFUSÉE** (`Excessive work parameter for passphrase`) par un binaire debug et
  **ACCEPTÉE** par le même code avec le plafond fixe. La restaurabilité est désormais une propriété
  du **fichier**, plus de la machine.
- `PLUME_BACKUP_SCRYPT_LOG_N` (borné `[10, 20]`) permet de remonter ce facteur. **Ce n'est utile que
  si vous savez que votre `PLUME_DB_KEY` est une phrase tapée par un humain** : le même secret protège
  déjà le tier froid à `log_n = 12` (et ses fichiers-jour partent à l'escrow **en copie verbatim**),
  donc monter le seul backup ne relève aucun plancher d'attaque.
- Le **mode destinataire age n'a aucun terme KDF** : c'est aussi pour ça qu'il reste le mode recommandé.

## Pré-requis d'escrow (HORS-cluster — responsabilité opérateur)

1. **Clé SQLCipher** (`PLUME_DB_KEY`) — à escrow. Requise pour **tout** restore (le restore
   re-chiffre la DB cible en SQLCipher avec cette clé), et pour déchiffrer les backups produits en
   **mode passphrase**.
2. **Identité age privée** — requise seulement en **mode destinataire** ; générée par l'opérateur,
   escrow **hors-ligne** (jamais en cluster) :
   ```sh
   age-keygen -o plume-backup-identity.key      # AGE-SECRET-KEY-1... (PRIVÉ, escrow hors-ligne)
   grep 'public key' plume-backup-identity.key   # age1...  (PUBLIC -> PLUME_BACKUP_AGE_RECIPIENT)
   ```
   La **clé publique** (`age1…`) va dans le déploiement (`PLUME_BACKUP_AGE_RECIPIENT`, non-secret). La
   **clé privée** ne quitte JAMAIS l'escrow ; elle n'est fournie qu'au moment d'un restore/drill.

## ⛔ GATE d'activation du mode destinataire (ORDRE IMPÉRATIF)

**NE PAS** poser `PLUME_BACKUP_AGE_RECIPIENT` **AVANT** d'avoir généré la paire ET escrow la clé
**privée** hors-ligne. Sinon les nouveaux backups deviennent **indéchiffrables** (aucune identité pour
les lire). Tant que `PLUME_BACKUP_AGE_RECIPIENT` est absent, les backups restent en **mode
passphrase** (comportement par défaut, byte-pour-byte inchangé). Séquence :

1. `age-keygen` → escrow la clé **privée** hors-ligne (+ copie de secours). Vérifier qu'elle est lisible.
2. Poser `PLUME_BACKUP_AGE_RECIPIENT: age1…` (clé **publique**) dans le déploiement (conteneur/sidecar
   qui exécute le backup) — ou, en **systemd host-natif**, dans `/etc/plume/soc.conf` : depuis le
   **2026-08-09** (P8.7-a) tous les réglages `PLUME_BACKUP_*` suivent la même précédence
   `env > PLUME_CONFIG > défaut`. *Avant cette date, ce destinataire écrit dans `soc.conf` était ignoré
   en silence et les archives repartaient en mode passphrase* : si vous exploitez un hôte configuré ainsi,
   vos archives antérieures sont **symétriques** — vérifiez-les avec `backup-verify` avant de compter
   dessus. Le démon nomme les clés concernées à son démarrage.
3. Appliquer (votre dépôt GitOps → redémarrage du pod). Le prochain backup est chiffré au destinataire
   (vérifier `backup-verify` → `Asymmetric`).
4. Faire un **DR drill** (ci-dessous) avec la clé privée escrow pour PROUVER que le nouveau backup se
   restaure. **Notez la date de bascule** dans votre propre documentation d'exploitation : les objets
   antérieurs restent en mode passphrase.

## Signature de l'émetteur : qui a produit l'archive

En mode destinataire, la clé publique `age1…` suffit à chiffrer : quiconque la connaît peut fabriquer
une archive au bon schéma. Une archive porte donc la **signature Ed25519 de son émetteur**, et
`restore` la vérifie **avant toute publication** contre les clés de confiance que **vous** fournissez ;
la clé publique que porte l'archive ne vaut jamais confiance par elle-même. Le mécanisme est décrit au
§3.6 de [`CHIFFREMENT-COMPRESSION.md`](CHIFFREMENT-COMPRESSION.fr.md).

| Réglage, sous-commande ou drapeau | Où | Effet |
|---|---|---|
| `backup-signing-keygen` | `plume-daemon backup-signing-keygen --out <fichier>`, sur une machine de confiance | engendre la paire : la clé **privée** est écrite dans `<fichier>` (créé en `0600`, un fichier existant — ou un lien — est **refusé**, jamais écrasé, et le refus dit comment remplacer une clé) ; seule la clé **publique** `plume-sig-ed25519:…` est affichée, sur la sortie standard. La clé privée n'est jamais affichée, journalisée ni passée en argument |
| `PLUME_BACKUP_SIGNING_KEY_FILE` | nœud qui sauvegarde (sous-commande `backup` et cycle natif) | chemin du fichier de la clé privée, relu à **chaque** sauvegarde : une clé remplacée sert dès la suivante, sans redémarrer. Lu comme le secret SSO par fichier : ses droits ne sont **pas** jugés, montez-le en lecture seule et en `0600`. Non posé, illisible ou mal formé : l'archive part **non signée**, et c'est dit |
| `PLUME_BACKUP_TRUSTED_SIGNERS` | là où l'on restaure ou vérifie (`restore`, `backup-verify`) | clé(s) publique(s) de confiance, séparées par des virgules ou des blancs. Une clé publique n'est **pas** un secret. Une entrée mal formée refuse la restauration et la vérification |
| `PLUME_BACKUP_REVOKED_SIGNERS` | là où l'on restaure ou vérifie (`restore`, `backup-verify`), et au besoin sur le nœud qui sauvegarde | clé(s) publique(s) **révoquée(s)**, même forme et même analyseur que les clés de confiance (une entrée mal formée refuse la restauration et la vérification). Une archive dont la signature se vérifie sous une clé révoquée est **refusée**, quel que soit son âge, même si la clé est encore de confiance : la révocation l'emporte. Sur le nœud qui sauvegarde, si sa propre clé de signature y figure, la sauvegarde n'est **pas** sautée : l'archive est produite, et chaque sauvegarde le dit (ligne de résultat, ligne de journal `[backup]`, événement de santé) |
| `--allow-unsigned` | `plume-daemon restore` | admet une archive **non signée** (une archive d'avant la signature) ; ne fait passer **ni** un signataire inconnu, **ni** un signataire révoqué, **ni** une signature invalide ; la ligne de résultat dit que l'archive a été admise sans signature |
| `--allow-revoked-signer=<empreinte>` | `plume-daemon restore` | admet l'archive d'**une** clé révoquée, nommée par son empreinte (les 16 caractères hexadécimaux qu'affichent la sauvegarde, `restore` et `backup-verify`) ; la signature doit toujours se vérifier ; la ligne de résultat le dit et une ligne `[restore]` est écrite au journal. `backup-verify` n'a pas ce drapeau : il dit le verdict |

Ce que `restore` fait de la signature :

| Archive | Mode destinataire | Mode passphrase, sans clé de confiance | Mode passphrase, avec clé de confiance |
|---|---|---|---|
| signée par une clé de confiance | restaurée, « signature vérifiée » | restaurée, « signataire NON JUGÉ » | restaurée, « signature vérifiée » |
| signée par une autre clé | **refusée** | restaurée, « signataire NON JUGÉ » | **refusée** |
| signature invalide (charge altérée, signature tronquée ou mal formée) | **refusée** | **refusée** | **refusée** |
| non signée | **refusée**, sauf `--allow-unsigned` | restaurée comme avant | **refusée**, sauf `--allow-unsigned` |
| signée par une clé de `PLUME_BACKUP_REVOKED_SIGNERS` | **refusée**, sauf `--allow-revoked-signer=<empreinte>` | **refusée**, sauf `--allow-revoked-signer=<empreinte>` | **refusée**, sauf `--allow-revoked-signer=<empreinte>` |

Un refus laisse la destination **absente ou intacte** et nomme sa cause : `restore : signature :
archive NON SIGNÉE`, `… signataire qui n'est pas de confiance`, `… signataire RÉVOQUÉ (clé <empreinte>, …)`,
ou `… signature INVALIDE`. Une archive dont on a retiré la trame de signature est une archive **non
signée**, refusée sans `--allow-unsigned`. La sauvegarde écrit `signature=signée (clé <empreinte>)`,
`signature=signée par une clé RÉVOQUÉE (clé <empreinte>, …)` ou `signature=NON SIGNÉE (<cause>)` sur sa
ligne de résultat ; une archive au destinataire non signée lève un événement de santé **non purgeable**
(`backup_signature=unsigned`), une archive signée par une clé révoquée un autre (`backup_signature=revoked_signer`). `backup-verify` dit la signature quand il relit la charge, et
« signature NON VÉRIFIÉE » en vérification structurelle ; l'attestation d'exercice porte un champ
`signature` (`verifiee`, `valide_non_jugee` ou `non_signee`).

Le geste complet :

```sh
# 1) sur une machine de confiance : engendrer la paire, garder la clé PUBLIQUE avec l'identité de séquestre
plume-daemon backup-signing-keygen --out /secrets/plume-backup-signing.key

# 2) sur le nœud qui sauvegarde : poser le fichier (lecture seule, 0600)
export PLUME_BACKUP_SIGNING_KEY_FILE=/secrets/plume-backup-signing.key

# 3) là où l'on restaure : la clé publique de confiance
export PLUME_BACKUP_TRUSTED_SIGNERS=plume-sig-ed25519:<64 hex>
plume-daemon restore /restore/plume-<TS>.db.age /data/soc.db --force

# 4) une archive d'avant la signature
plume-daemon restore /restore/plume-<TS>.db.age /data/soc.db --force --allow-unsigned
```

Ce que la signature ne couvre pas : les jours froids mis à l'abri (copies verbatim, sans trame). Ce
qui authentifie un jour froid remis en place est autre chose. Il ne se déchiffre que sous la clé
dérivée de celle du tenant : un fichier fabriqué sans elle, ou celui d'un autre tenant, est refusé.
L'environnement, le jour et la séquence liés à l'intérieur du fichier chiffré doivent être ceux de la
ligne `cold_seal` qui le désigne : un fichier déplacé depuis un autre jour, une autre séquence ou un
autre environnement est refusé. Un jour refusé n'est jamais servi comme vide : la lecture de ses
événements échoue et dit que la lecture froide n'a pas été faite. Un agrégat servi par le pré-agrégé
froid n'ouvre aucun fichier : un fichier remplacé ne le change pas, et il n'en dit rien. La ligne porte
aussi le condensé SHA-256 du fichier tel que publié (chiffré), écrit dans la même transaction que la
ligne : chaque lecture froide le compare après la liaison d'identité, et le vieillissement le compare
avant de retirer quoi que ce soit de la base chaude ; une version antérieure du même fichier, de même
identité mais d'un autre contenu, est donc refusée. Une ligne scellée avant le condensé (colonne vide)
est toujours lue : elle lie le fichier à sa ligne par l'identité seule, et le plan d'escrow compte ces
lignes à chaque cycle (« jour-file(s) scellé(s) sans condensé »). L'escrow local copie chaque fichier en
vérifiant ce condensé, et une copie restée sous la même clé avec un autre contenu (un jour scellé de
nouveau) est mise de côté sous la destination, puis recopiée (une recopie qui ne publie rien remet la
copie d'avant sous sa clé) ; `cold-backup-plan`, qui ne voit que des clés, la dit « copie(s) à l'abri
non confirmée(s) » et ne l'émet pas, sauf si l'exécutant donne sur l'entrée, après la clé et une
tabulation, le SHA-256 hexadécimal de l'objet : égal au condensé du sceau, la copie compte à l'abri. Cette ligne, enfin,
vient de l'archive chaude restaurée et vaut ce que vaut l'archive. Ce que l'exploitant vérifie : la clé du tenant est celle qui ouvre la
base, la signature de l'archive chaude a été vérifiée (une archive admise par `--allow-unsigned`, ou
par le levier d'une clé révoquée, ne garantit rien des jours froids qu'elle désigne), et le plan
d'escrow ne signale aucun jour scellé absent du disque. Un fichier présent sans ligne n'y est attendu
que si l'archive chaude précède le dernier scellement (point 3 de « Le tier froid » ci-dessus).

### Remplacer une clé de signature

L'empreinte est ce qui lie une archive à sa clé : la sauvegarde écrit `signature=signée (clé <empreinte>)`
pour chaque archive, et `backup-verify` affiche la même empreinte quand il relit la charge. Une archive
dépend de l'ancienne clé tant qu'une archive signée par elle est encore retenue.

**Remplacement prévu** (l'ancienne clé n'est pas compromise) :

```sh
# 1) sur une machine de confiance : un fichier NEUF — keygen ne remplace jamais un fichier présent
plume-daemon backup-signing-keygen --out /secrets/plume-backup-signing-next.key

# 2) là où l'on restaure : faire confiance à l'ancienne ET à la nouvelle clé publique
export PLUME_BACKUP_TRUSTED_SIGNERS=plume-sig-ed25519:<old>,plume-sig-ed25519:<new>

# 3) sur le nœud qui sauvegarde : basculer le fichier ; la sauvegarde suivante est signée par la nouvelle clé
export PLUME_BACKUP_SIGNING_KEY_FILE=/secrets/plume-backup-signing-next.key

# 4) attendre qu'aucune archive retenue ne soit signée par l'ancienne clé (rétention), empreintes à l'appui
plume-daemon backup-verify /restore/plume-<TS>.db.age

# 5) puis retirer l'ancienne clé des clés de confiance, ou la révoquer
export PLUME_BACKUP_TRUSTED_SIGNERS=plume-sig-ed25519:<new>
```

**Clé volée** : révoquer **d'abord**, remplacer ensuite. La révocation fait refuser toute archive signée
par cette clé — contrefaçons comprises —, anciennes comprises ; une archive dont vous avez encore besoin
se restaure en nommant explicitement la clé, ce qui est journalisé. **Le drapeau ne distingue pas votre
archive d'une contrefaçon signée avec la clé volée** : les deux se vérifient sous elle. Ne l'employez que
pour une archive dont vous établissez l'origine autrement (une copie gardée là où le voleur n'écrivait
pas, une somme de contrôle relevée avant le vol).

```sh
# 1) là où l'on restaure (et sur le nœud qui sauvegarde, pour que chaque sauvegarde le dise)
export PLUME_BACKUP_REVOKED_SIGNERS=plume-sig-ed25519:<stolen>

# 2) engendrer une paire neuve dans un fichier neuf, faire confiance à sa clé publique, basculer PLUME_BACKUP_SIGNING_KEY_FILE (étapes 1 à 3 ci-dessus)

# 3) une archive signée par la clé révoquée qu'il faut restaurer quand même : nommer son empreinte
plume-daemon restore /restore/plume-<TS>.db.age /data/soc.db --force --allow-revoked-signer=<empreinte>
```

## Restaurer un backup (DR réel)

```sh
# 1) Récupérer l'objet depuis le stockage objet (ici avec le client MinIO `mc`)
mc cp <votre-bucket>/plume/plume-<TS>.db.age /restore/plume-<TS>.db.age

# 2a) Backup en MODE PASSPHRASE : seule la clé SQLCipher suffit
export PLUME_DB_KEY_FILE=/etc/plume/db/db.key            # ou PLUME_DB_KEY=<clé> (escrow)
plume-daemon restore /restore/plume-<TS>.db.age /data/soc.db --force

# 2b) Backup en MODE DESTINATAIRE : clé SQLCipher (cible) + identité age PRIVÉE (source)
export PLUME_DB_KEY_FILE=/etc/plume/db/db.key
export PLUME_BACKUP_AGE_IDENTITY_FILE=/escrow/plume-backup-identity.key   # depuis l'escrow, JAMAIS en cluster
export PLUME_BACKUP_TRUSTED_SIGNERS=plume-sig-ed25519:<64 hex>   # clé publique de signature (ci-dessus)
plume-daemon restore /restore/plume-<TS>.db.age /data/soc.db --force
```

La destination est la base que le démon ouvrira, son `PLUME_DB` : `/data/soc.db` dans l'image livrée
(`Dockerfile`), `/var/lib/plume/db/soc.db` sur un hôte installé par `bootstrap.sh` (`/etc/plume/soc.conf`).
Une autre destination laisse le démon sur son ancienne base. Restaurez démon arrêté, comme pour la copie
du timer hôte. `restore` refuse d'écraser une DB existante sans `--force`. La DB restaurée est byte-rejouable
(round-trip prouvé par les tests).

> ⚠️ **Lisez le code de sortie de `plume-daemon restore` LUI-MÊME, jamais celui d'un tube** (`P8.10-k`,
> mesuré le 2026-09-09 sur le binaire : un déchiffrement qui échoue — passphrase ou identité absente —
> rend **1**, imprime « déchiffrement age … No matching keys found », et **ne crée pas** la destination ;
> avec `--force` sur une base existante, l'ancienne base reste **intacte**). Le code **zéro** et le fichier
> **vide** vus pendant un incident viennent d'une forme de shell, pas de la commande : à travers un tube
> (`… | tee`, `… | zstd -d > fichier`), `$?` est celui du DERNIER programme, et une redirection crée le
> fichier avant que quiconque n'ait déchiffré quoi que ce soit. `set -o pipefail`, ou lisez `${PIPESTATUS[0]}`,
> et ne relancez jamais le démon sur une destination que `restore` n'a pas annoncée en sortie standard.


## Vérification automatisée (restore-test) et sa dégradation assumée

Le restore-test **in-cluster** ne peut PAS détenir l'identité privée (la mettre en cluster ruinerait le
modèle du mode destinataire). Comportement de `plume-daemon backup-verify <obj>` :

- **Mode passphrase** : `PLUME_DB_KEY` est disponible → **vérif COMPLÈTE** : déchiffre, rejoue dans une
  base jetable, **la rouvre avec sa clé et en compte le contenu** (tables de données et lignes). Une
  archive qui se déchiffre et se rejoue mais ne rend **aucune ligne** est un **ÉCHEC** — c'est
  précisément le cas qu'un contrôle « pas d'erreur » laissait passer.
- **Mode destinataire** : identité privée **absente** → **vérif STRUCTURELLE** : valide l'en-tête
  age v1, le stanza destinataire (`X25519`), et une taille plausible — **sans déchiffrer**. Sortie 0 =
  structurellement sain ; le log indique clairement que la vérif complète exige l'identité escrow.

En mode destinataire, la **vérif complète** devient donc un **DRILL DR périodique** (mensuel
recommandé), exécuté hors-ligne / dans un pod jetable avec l'identité privée escrow :

```sh
export PLUME_DB_KEY=<clé-escrow>
export PLUME_BACKUP_AGE_IDENTITY_FILE=/escrow/plume-backup-identity.key
plume-daemon backup-verify /restore/plume-<TS>.db.age   # -> full_decrypt_verified=true attendu
```

**NE JAMAIS** stocker l'identité privée dans un Secret k8s pour automatiser ce drill : c'est
précisément l'exposition que le mode destinataire élimine.

## L'exercice de restauration : sa trace, et ce qui rend son absence visible

Une sauvegarde dont **aucune ligne n'a jamais été restaurée** est une garantie non éprouvée. Le drill
ci-dessus a lieu hors ligne, sur une machine que la production ne voit pas : sans trace, rien ne
distingue « exercice fait le mois dernier » de « jamais fait depuis l'installation ».

**Une vérification complète réussie émet une ATTESTATION** — une ligne sur la sortie standard, qui ne
porte que des faits produits par l'exercice (archive, taille, mode de chiffrement, tables et lignes
restaurées) et **aucun secret** :

```
PLUME-EXERCICE-RESTAURATION-1 {"ts":…,"archive":"plume-<TS>.db.age","archive_octets":…,
                               "chiffrement":"asymmetric","tables":…,"lignes":…}
```

Cette ligne se ramène sur le nœud — copier-coller, clé USB, `ssh` — **sans qu'aucune identité privée ne
fasse le voyage inverse** :

```sh
# sur la machine d'exercice (isolée, avec l'identité d'escrow)
plume-daemon backup-verify /restore/plume-<TS>.db.age > /media/attestation.txt

# sur le nœud (qui n'a jamais vu l'identité privée) — forme hôte natif
sudo env PLUME_CONFIG=/etc/plume/soc.conf /usr/local/bin/plume-daemon restore-drill record < /media/attestation.txt
sudo env PLUME_CONFIG=/etc/plume/soc.conf /usr/local/bin/plume-daemon restore-drill status     # sortie 0 = éprouvé récemment ; 3 = un exercice est DÛ
```

En Docker et en k3s, les deux se lancent dans le conteneur du démon, l'attestation arrivant par l'entrée
standard (`-T` pour Docker, `-i` pour k3s) :

```sh
docker compose exec -T soc plume-daemon restore-drill record < /media/attestation.txt
kubectl -n soc exec -i deploy/soc -- plume-daemon restore-drill record < /media/attestation.txt
```

et de même `restore-drill status`, sans redirection. En hôte natif, `sudo` ne transmet pas le
`PLUME_CONFIG` de l'unité : sans lui, `record` écrit l'attestation dans `/var/lib/plume/db/plume.db` et
`status` lit cette même base, qui n'est pas celle du démon. `record` écrit dans la base : sur un nœud
neuf, démarrez le démon une fois avant, sinon il la crée en clair
([`INSTALLER-SANS-OUVRIR-DE-BRECHE.md` §1.1](INSTALLER-SANS-OUVRIR-DE-BRECHE.fr.md#11-démarrer-le-démon-une-fois-avant-toute-sous-commande-qui-écrit-dans-la-base)).

`record` **refuse** une attestation datée dans le futur (au-delà d'une heure de tolérance d'horloge),
une attestation plus ancienne que celle déjà enregistrée, et une attestation qui n'atteste rien
(zéro table ou zéro ligne).

**Ce que l'exploitant lit sans rien lancer**, une fois l'attestation posée :

| Où | Quoi |
|---|---|
| `/api/system/health`, panneau Système | composant `restauration` — `jamais` / `frais` / `perime` / `mode_non_eprouve`, avec l'âge |
| `/metrics` | `plume_restore_drill_overdue` (1 = un exercice est dû), `plume_restore_drill_age_seconds` et `plume_restore_drill_last_success_timestamp_seconds` — **absentes tant qu'aucun exercice n'a eu lieu**, parce qu'un âge de 0 se lirait « restauré à l'instant » |
| SOC | événement `health` **non purgeable** émis par tout chemin qui publie une archive — la sous-commande `backup` et le cycle natif du démon (dédup quotidienne) — tant qu'un exercice est dû |

Deux règles portées par le mécanisme, et pas par une phrase :

1. **`PLUME_RESTORE_DRILL_MAX_AGE_DAYS`** (défaut **31**, `0` = suivi désactivé et affiché comme tel)
   fixe à partir de quand un exercice est périmé. L'état **vieillit** : il passe seul de `frais` à
   `perime`.
2. **Un exercice mené sur le chemin symétrique ne clôt pas l'obligation d'une installation qui
   séquestre en asymétrique** (`PLUME_BACKUP_AGE_RECIPIENT` posé) : l'état est alors
   `mode_non_eprouve`, parce que le chemin qui servira au sinistre — l'identité privée hors cluster —
   n'a pas été emprunté.

**Ce que cela ne prouve pas**, et c'est dit ici pour être opposable : l'attestation défend contre
l'**oubli**, pas contre une falsification délibérée — une ligne peut être recopiée à la main. Le
séquestre, lui, reste intact : aucune identité privée ne vit dans le dépôt, dans un test, ni dans
l'intégration continue.

## La copie hors site : ce que plume en sait, et ce qu'il avoue

Le magasin des sauvegardes peut vivre sur le même disque que la base : perdre ce disque perd alors
la base ET ses sauvegardes. La copie hors site est **tirée** par un poste extérieur (la production
n'a aucun accès vers lui). Après chaque copie vérifiée, ce poste demande au nœud, par une commande
forcée, d'écrire un fichier d'attestation d'**une ligne**, daté à l'horloge du nœud :

```
<horodatage unix> plume-AAAAMMJJTHHMMSSZ.db.age <sha256 hexadécimal, 64 caractères>
```

plume lit ce fichier à chaque calcul de santé (lecture bornée, aucune base ouverte) et en publie
l'âge. Le chemin du fichier n'est jamais servi : le détail nomme le réglage, pas sa valeur.

| Réglage | Défaut | Effet |
|---|---|---|
| `PLUME_COPIE_HORS_SITE_ATTESTATION` | vide | chemin du fichier d'attestation (montable en lecture seule) ; vide = copie **non déclarée** |
| `PLUME_COPIE_HORS_SITE_MAX_AGE_HEURES` | `48` | âge au-delà duquel la copie est **périmée** ; `0` = suivi désactivé et dit ; une valeur qui n'est pas un entier positif ou nul est **refusée** et nommée, jamais remplacée par le défaut |

| État (`copy_state`) | Couleur | Ce qu'il dit |
|---|---|---|
| `non_declaree` | jaune | aucun fichier déclaré : plume ne sait pas si les sauvegardes quittent le disque. Jaune et non `idle`, parce que `idle` compte comme un vert dans `plume_component_up` et dans la posture, alors que c'est exactement le risque que ce composant existe pour dire ; pas rouge, parce qu'aucun sous-système n'est en panne maintenant |
| `non_suivi` | `idle` | `PLUME_COPIE_HORS_SITE_MAX_AGE_HEURES=0`, et le détail le nomme |
| `refusee` | jaune | une attestation attendue n'a pas pu être établie ; la cause est dans `refusal` et le détail dit que ce n'est **pas** « jamais copiée » |
| `fraiche` | vert | dernière copie dans l'âge maximal (bord compris) : âge, nom d'archive, empreinte |
| `perimee` | jaune | dernière copie plus vieille que l'âge maximal |

Causes d'un refus (`refusal`) : `reglage_age_illisible`, `attestation_absente`,
`attestation_illisible` (errno), `attestation_pas_un_fichier`, `attestation_trop_grande` (taille au-delà de
la borne de lecture, fichier non lu), `ligne_hors_forme` (pas exactement une ligne de trois champs séparés
par une espace, `\n` final admis), `horodatage_hors_forme`, `nom_d_archive_hors_forme`,
`empreinte_hors_forme`, `datee_dans_le_futur` (au-delà d'une heure d'avance).

`/metrics` en dérive `plume_offsite_copy_overdue` (1 = périmée) et `plume_offsite_copy_age_seconds`,
**absentes tant que rien n'est établi** (non déclarée, refusée, non suivie) : une alerte se câble sur
`plume_offsite_copy_overdue == 1` **et** sur `plume_component_up{component="copie_hors_site"} < 1`.

**Ce que cela ne prouve pas** : l'attestation dit qu'une copie a eu lieu, pas qu'elle se restaure
(c'est l'objet de l'exercice ci-dessus), et elle défend contre l'**oubli** (une tâche qui ne tourne
plus), pas contre une ligne écrite à la main.

## Rotation

- **Clé SQLCipher** : rotation = re-chiffrer la DB live ; les backups en mode passphrase restent
  lisibles avec l'**ancienne** clé (escrow historisé).
- **Identité age de backup** : générer une nouvelle paire, poser la nouvelle clé **publique**, escrow
  la nouvelle **privée** ; conserver l'ancienne privée tant que des backups chiffrés avec l'ancienne
  clé sont dans la rétention (fenêtre `PLUME_BACKUP_KEEP`). Découplé de la clé SQLCipher : les deux
  rotations sont indépendantes.
- **Clé de signature des archives** : paire neuve dans un fichier neuf, les deux clés publiques de
  confiance, bascule de `PLUME_BACKUP_SIGNING_KEY_FILE`, puis l'ancienne clé retirée ou révoquée quand
  plus aucune archive retenue n'en dépend ; une clé volée se révoque d'abord (`PLUME_BACKUP_REVOKED_SIGNERS`).
  Les étapes sont dans « Remplacer une clé de signature » ci-dessus.
