// plume-daemon : ingère le spool -> SQLite, sert l'API + la PWA, applique basic_auth + anti-rebinding.
// Binaire unique tout-en-un (pas de Caddy). Config via /etc/plume/plume.conf (ou variables d'env).
// CLI : `plume-daemon hashpw '<motdepasse>'` -> imprime un hash bcrypt pour PLUME_PASS_HASH.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use parking_lot::Mutex;
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, Path, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
    Extension, Json, Router,
};
use base64::Engine;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use tower_http::services::ServeDir;

// ---- Modules extraits de main.rs (refactor split #25 — réorganisation byte-identique) ----
mod db_open; // LA PORTE : seule détentrice d'une ouverture SQLite nue -> écrire sans le contrat de schéma ne compile pas
pub(crate) use db_open::*;
mod backup;
pub(crate) use backup::*;
// P8.3-a — L'EXERCICE DE RESTAURATION : l'attestation d'une remise en service réussie, son
// vieillissement, et ce qu'un exploitant en lit. PAS de `use …::*` : les noms restent qualifiés, pour
// qu'une lecture de `metrics.rs` ou de `main.rs` voie d'où sort chaque pièce du suivi.
mod exercice_de_restauration;
mod copie_hors_site; // la dernière copie hors site attestée par le poste qui la tire : âge, refus nommés, jauges plume_offsite_copy_*
// SINK OBJET COMPATIBLE S3 DE L'ORDONNANCEUR DE SAUVEGARDE. GATE DE COMPILATION `s3_backup` : sans la
// feature ce module n'existe PAS, et l'ordonnanceur refuse une destination `s3://` comme il le faisait
// déjà -> mode 0 inchangé. La feature n'ajoute AUCUNE caisse au graphe (signature v4 = HMAC-SHA256 +
// SHA-256, tous deux déjà dans `util::hexcrypto` ; transport = `util::http_client` + rustls/ring déjà liés).
// PAS de `use sink_s3::*` : les noms restent qualifiés, pour qu'une lecture de `server/mod.rs` voie d'où sort
// chaque pièce du dépôt distant.
#[cfg(feature = "s3_backup")]
mod sink_s3;
mod disk; // garde disque / cardinalité à l'ingest + alerte pré-saturation (#29) — mesure statvfs (unsafe) isolée
pub(crate) use disk::*;
mod util;

mod tmp_possede; // LE COFFRE du répertoire temporaire : seule détentrice d'un accès à $TMPDIR -> une fixture qui ne possède pas son temporaire ne compile pas (build.rs)
pub(crate) use util::*;
mod collected; // INVENTAIRE de ce que les collecteurs/agent LIVRÉS émettent réellement -> ORACLE D'INERTIE (séparé de la table de TRADUCTION Sigma)
mod sigma;
mod attack_names; // P11.6-a : les NOMS des techniques ATT&CK, servis à côté de l'identifiant par la matrice de couverture
pub(crate) use sigma::*;
mod seeds;
pub(crate) use seeds::*;
mod migrate;
pub(crate) use migrate::*;
mod overlays;
pub(crate) use overlays::*;
mod overlays_oac; // #55 observability-as-code : overlays config.d des OBJETS DE CONFIG (dashboards/notifiers/…)
pub(crate) use overlays_oac::*;
mod parsers;
pub(crate) use parsers::*;
mod processors;
pub(crate) use processors::*;
mod crypto;
pub(crate) use crypto::*;
mod ingest;
pub(crate) use ingest::*;
mod query_exec;
mod qid_de_proprietaire; // P10.32-c : LE QID D'ANNULATION LIÉ À SON PROPRIÉTAIRE PAR LE TYPE — champs privés, aucune conversion depuis un texte, un seul constructeur hors tests (l'AuthUser de l'appelant + le corps) ; le registre d'annulation et tous les chemins de lecture qui y mènent ne prennent que lui
pub(crate) use query_exec::*;
mod regex_de_requete; // P10.32-q : LE MOTIF REGEX D'UNE REQUÊTE — un constructeur borné (longueur, taille du programme, cache du DFA paresseux) commun au chaud et au froid, un cache à plusieurs motifs servis par référence
mod integrity_check; // P10.33-v : LE CONTRÔLE D'INTÉGRITÉ SQLITE en lecture seule (quick_check, integrity_check, cipher_integrity_check) — trois sorties (0 sain, 1 corrompu, 2 aucun verdict), état des fichiers par `stat` seul, jamais de création ni de suppression de -wal/-shm
mod reindexation; // LA RÉINDEXATION BORNÉE : `reindex` répare des index désaccordés de leur table (REINDEX un index par transaction) après un contrôle complet dont TOUTES les lignes sont de cette classe, relit chaque nom au schéma, rejuge après ; refus sinon, rien d'écrit
mod db_ventilation; // OÙ PARTENT LES OCTETS : ventilation par objet, DÉRIVÉE du schéma (opt-in, dbstat parcourt tout)
mod ventilation_serie; // LA MÊME MESURE, DANS LE TEMPS : tick lent -> table `metric` -> `metric_rollup` (90 j) -> SOQL `metric`. Un refus de publier reste un TROU, jamais un zéro
mod limite_corps; // LE PLAFOND DE TAILLE D'UN CORPS INGERE : la limite qui MORD comptait des octets et ne le disait pas -> un seul auteur pour ce plafond ET pour son message
mod limite_cgroup; // LA LIMITE DE GROUPE DE CONTRÔLE QUI TUE, LUE ET JAMAIS SUPPOSÉE : trois verdicts exclusifs (octets / aucune / illisible), module feuille de `sqlite_plafond`
mod quota_deversement; // LE QUOTA DU DÉVERSEMENT : ce qui est écrit en clair hors de la base chiffrée est BORNÉ (mesuré sur les descripteurs détenus), ou le refus est DIT — module feuille de `sqlite_plafond`
mod tri_des_connexions; // CE QU'UNE CONNEXION FAIT DE SES TRIS (`S26`) : le verdict `Tri` lu sur le moteur (`compile_options` + réglage local), le désaccord avec le mode et le refus de démarrer — module feuille de `sqlite_plafond`
mod repertoire_de_deversement; // LE RÉPERTOIRE DE DÉVERSEMENT DES TRIS : choisi (`SQLITE_TMPDIR` explicite, sinon `sqltmp` à côté de la base en 0700), contrôlé par une sonde d'écriture, résidus en clair MESURÉS — module feuille de `sqlite_plafond`
mod couverture_du_plafond; // LA COUVERTURE DU PLAFOND : le budget SQLite confronté à la limite du cgroup, quatre verdicts exclusifs (protégé / dépassé / sans limite / illisible) et la phrase `[couverture=…]` de la bannière — module feuille de `sqlite_plafond`
mod sqlite_plafond; // LE PLAFOND MÉMOIRE D'UNE LECTURE : sous `temp_store` en mémoire, SQLite n'a AUCUN chemin de code pour déverser un tri -> un seul auteur pour ce budget
mod wal_empreinte; // P10.16-a : L'EMPREINTE DU JOURNAL D'ÉCRITURE — la CRÊTE n'est pas bornable (elle dépend des lecteurs qui refusent le checkpoint), le RÉSIDU l'est, et c'est lui qu'on porte au budget
mod query_timing; // LE DÉCOUPAGE DU TEMPS D'UNE REQUÊTE : l'attente d'un permit n'est fabricable QUE par l'acquisition
pub(crate) use query_timing::*;
// P7.8-a : CE QUE COÛTE LA BORNE INTERACTIVE, PAR ROUTE — attente du permit ET travail permit en main,
// séparés (un total confond les deux et désigne le mauvais levier), saturation publiée, cardinalité
// plafonnée. Noms QUALIFIÉS (pas de `use ... ::*`) : une lecture de `query_timing`/`server` doit voir
// d'où sort la mesure, comme pour `sink_s3`.
mod semaphore_interactif;
// P10.9-a : QUELS INDEX SERVENT VRAIMENT, ET À QUELLE CLASSE DE CONSOMMATEUR — le lecteur de plan
// (une seule copie, partagée avec le rejeu du corpus fermé) et l'observatoire d'exécution, ÉTEINT par
// défaut. Il publie AUSSI le régime de statistiques sous lequel il a lu : un plan choisi sans
// statistiques d'index détaillées n'est pas représentatif, et un verdict qui tairait ce régime
// laisserait retirer un index sur une mesure qui ne pouvait pas trancher. Noms QUALIFIÉS.
mod index_usage;
mod soql_glue;
pub(crate) use soql_glue::*;
mod field_filter; // #45 FIELD FILTERS : registre de masquage par champ (rôle/tenant/env), résolu en FieldMaskSet
mod knowledge; // #46 KNOWLEDGE OBJECTS : registre alias/calc/eventtype/tag, résolu en KnowledgeSet (auto-appliqué au compilo GXQL)
mod datamodels; // #47 DATA MODELS + PIVOT : logique pure (validation objets/champs, chaîne de contraintes, générateur pivot_to_soql -> GXQL, jamais SQL)
pub(crate) use field_filter::*;
pub(crate) use knowledge::*;
pub(crate) use datamodels::*;
mod rollup_coverage; // L'INVARIANT de la route de rollups : ce que le rollup COUVRE ne se déclare pas, il s'établit
pub(crate) use rollup_coverage::*;
mod topn_cap; // Le PLAFOND top-N ne se déclare pas sans son AMPLEUR : `truncated` est un type, plus un booléen
pub(crate) use topn_cap::*;
mod rollup_route;
pub(crate) use rollup_route::*;
mod ledger;
pub(crate) use ledger::*;
mod governance; // #59 GOUVERNANCE ENTREPRISE : legal-hold (rétention-lock fail-closed), export streaming du ledger (chaîne préservée), rôles composables (plafond=base, default-deny)
pub(crate) use governance::*;
mod copie_chainee; // P10.27-k : LA VÉRIFICATION HORS LIGNE D'UNE COPIE CHAÎNÉE (registre, journal de contrôle) — deux ancrages, et une ligne répétée à l'identique écartée et comptée, jamais lue comme une rupture
mod rollups;
pub(crate) use rollups::*;
// PURGE EXPLICITE D'ÉVÉNEMENTS — la seule suppression de `event` DEMANDÉE PAR UN HUMAIN. Il en existe
// QUATRE autres, automatiques (2 plafonds volumétriques dans `rollups`, 2 migrations par source) :
// l'en-tête de `purge.rs` les nomme, après avoir annoncé le contraire jusqu'au 2026-08-06.
// Déclaré APRÈS `rollups` (il consomme `retention_nonpurge_for`/`rollup_insert_sql_into`) et APRÈS
// `governance` (legal-hold). Les TYPES du pipeline (`PurgeWindow`/`PurgeScope`/`PurgePlan`/`ConfirmedPurge`/
// `PurgeInscribed`) ont des champs PRIVÉS : ce `use` réexporte les NOMS, jamais de quoi les fabriquer
// autrement que par les constructeurs faillibles du module. C'est ce qui rend « purger sans borne / sans
// simuler / sans inscrire au registre » non représentable ailleurs dans la crate.
mod purge;
pub(crate) use purge::*;
// #18 Phase 1 — TIER FROID PARQUET (writer + aging). GATE DE COMPILATION `cold_tier` : sans la feature, ce
// module n'existe PAS -> build/mode 0 byte-identiques (aucune dép `parquet` linkée). Le gate RUNTIME
// `PLUME_COLD_TIER` (dans cold_age_run) le rend en plus inerte tant qu'il n'est pas explicitement activé.
#[cfg(feature = "cold_tier")]
mod cold_store;
// CE QUE LE DÉMON DIT DE SON TIER FROID AU DÉMARRAGE. DÉLIBÉRÉMENT NON GATÉ, et c'est tout l'intérêt : le
// cas « la capacité n'est PAS dans ce binaire » ne peut, par construction, pas être dit par `cold_store`
// (qui n'existe pas alors) — or c'est LE cas qui a laissé trois jours de production croire à un tier froid
// inexistant. Seule la RÉCOLTE de l'état a deux corps `cfg`. `allow(dead_code)` : un binaire donné
// n'ATTEINT que deux des trois états (sans la feature, `Inactif`/`Actif` ne sont jamais construits ; avec
// elle, `NonCompile` ne l'est jamais), mais les TROIS phrases doivent exister des deux côtés — c'est ce qui
// permet de les distinguer.
#[allow(dead_code)]
mod cold_banniere;
// CE QUE COÛTE UN VIEILLISSEMENT FROID, DANS LE TEMPS. NON GATÉ pour la MÊME raison que `cold_banniere` :
// la logique (ce qui se publie, ce qui reste un trou) et l'INSTRUMENT de mesure (crête RSS ramenée à la
// fenêtre, CPU du fil) doivent être testables dans le build PAR DÉFAUT, sinon la garde ne s'exécuterait que
// derrière `--features cold_tier`. Seul l'APPELANT (`cold_store::aging`) est gaté. `allow(dead_code)` : sans
// la feature, rien n'ouvre de fenêtre ni ne publie -> mode 0 byte-identique (aucun appel, aucune écriture).
#[allow(dead_code)]
mod vieillissement_serie;
mod attente_serie; // P10.11-a : CE QU'UNE PASSE DE VIEILLISSEMENT COÛTE À UN ANALYSTE — l'attente du permit ET celle du verrou partagé, en SEAUX et en MAXIMUM (une moyenne masque une exposition rare et concentrée, un p99 aussi), sur la même échelle de temps que la fenêtre de la passe
mod maintenance;
pub(crate) use maintenance::*;
mod compactage_fts; // P10.7-b : LA FUSION DES SEGMENTS FTS5 — une purge fait GROSSIR l'index plein-texte, et plume ne fusionnait JAMAIS. Budget NÉGATIF (le positif ne rend rien), verrou relâché par passe, issue TYPÉE (aucune variante hors `Rendue` ne peut annoncer d'octets)
mod sondes; // LES SONDES DE FRAÎCHEUR : ce qu'une sonde OBSERVE, la requête DÉRIVÉE, et CE QUI BORNE SON COÛT — une sonde dont personne ne sait ce qu'elle coûte ne compile pas (P3.7-a)
// Import EXPLICITE et non `sondes::*` : `topn_cap` exporte AUSSI un type `Sonde` (l'ampleur d'un
// plafond top-N, sans rapport). Tant que `Sonde` était défini DANS la racine, l'item local primait sur
// les glob imports ; extrait dans un module, un glob le mettrait à égalité avec `topn_cap::Sonde` ->
// E0659 sur les 23 sites d'appel. Un import nommé prime sur tout glob : la résolution redevient
// EXACTEMENT celle d'avant l'extraction.
pub(crate) use sondes::{
    cadence_declaree, cadence_du_feed, CadenceDeclaree, CadenceExploitant, Portee, Sonde, COLLECTORS, DDL_IDX_BATTEMENT_SANTE,
    IDX_BATTEMENT_SANTE, NATURES_DECLARABLES,
};
#[cfg(test)] // `Cout` n'est consommé que par `tests/sondes_cout.rs` : hors cfg(test), l'import serait inutilisé (P8.5-d)
pub(crate) use sondes::Cout;
mod sonde_de_flotte; // P3.2-a : LA SONDE DE FLOTTE — un hôte qui se tait ENTIÈREMENT lève un signal, rendu comme un COMPTE et non comme une série par hôte (la portée par hôte des 23 sondes multiplierait la cardinalité par la taille du parc)
pub(crate) use sonde_de_flotte::*;
mod sonde_du_magasin_de_secrets; // P9.8-a : LE MAGASIN DE SECRETS QUI NE PEUT PLUS SERVIR — un coffre scellé éteint la rotation des clés de TOUS ses consommateurs à la fois, et rien ne le disait hors d'une commande d'exploitant (mesuré : les seules sorties étaient `eprintln!` et `exit(78)`). Le signal porte sur le MAGASIN, jamais sur ses consommateurs (une alerte, pas vingt-sept), il ne conclut RIEN sans relevé, et il se résout au premier relevé qui voit les magasins prêts
mod imputation; // S7 : À QUELLE SOURCE UNE ALERTE SE RAPPORTE — lue dans la DONNÉE (colonne `event.source`, descripteur de sonde), plus dans la prose de la règle ; et un INCONNU NOMMÉ quand elle n'est pas déterminable
mod preuves_d_alerte; // P11.25-g : LES PREUVES D'UNE ALERTE DE RÈGLE — la requête de preuves déclarée par la règle (rule.evidence_query), jouée par le chemin de la règle à la levée, écrite sur l'alerte (alert.evidence) en trois issues datées : établies (bornées, coupe dite), aucune ligne, non établies (cause fermée)
pub(crate) use imputation::*;
mod controles_de_defense; // P11.18-i : CE QU'UN INSTANTANÉ DE CONTRÔLES DIT
mod fondement; // P11.14-h : SUR QUOI UNE ALERTE EST FONDÉE, écrit à la levée dans un vocabulaire fermé
mod population_de_calibrage; // P4.12-g : SUR QUELLE POPULATION une règle livrée a été calibrée, lisible par le code — l'alerte NOMME les contrôles manquants, la machine et depuis quand (les trois étaient déjà en base, aucune n'était rendue) ; et un catalogue VIDE se dit au lieu de rendre « 0 manquant »
mod maj_corroboree; // P5.7-b : LE SOC S'ALERTE SUR SA PROPRE MISE À JOUR — un dépôt d'unité systemd n'est reclassé que si son CONTENU est celui d'une unité livrée par ce build ET qu'un déploiement daté vient d'avoir lieu ; jamais sur un nom, et l'événement n'est jamais effacé
pub(crate) use maj_corroboree::*;
mod overlays_adossement; // P4.1-r : CE QUI ADOSSE UN OVERLAY À UN FICHIER — le listing de config.d lu ou AVOUÉ (jamais « vide » faute de savoir), le bilan d'un chargement, et le REFUS d'élaguer sur un adossement illisible (un dossier de règles momentanément illisible supprimait TOUTES les règles livrées)
mod bilan_de_tick; // P4.1-r : CE QU'UN TICK DE FOND REND — le compte des éléments dus ABANDONNÉS, ou l'aveu que la liste n'a pas pu être lue ; le planificateur l'absorbe et la surface d'état le lit (un tick qui n'évalue rien n'est plus « vert »)
mod detection_aveugle; // P3.9-a : UNE RÈGLE ABANDONNÉE À RÉPÉTITION EST UNE DÉTECTION ÉTEINTE — la cause de l'abandon conservée (ensemble fermé), un compte consécutif par règle qui persiste, et au seuil dérivé de l'intervalle une alerte de cécité par le chemin des alertes de capteur muet, résolue à la première évaluation réussie
mod entrees_scriptees; // P9.5-a : LE GESTE QUI BRANCHE UNE SOURCE, dérivé de ce que le dépôt livre — entrée scriptée (fichier et destination), capteur shell (répertoire de l'amorçage), ou fichier émetteur seul ; deux tables miroirs de l'arbre, tenues par témoins
mod mesure_environnement; // S32 : une lecture d'environnement qui échoue n'est PAS un zéro — un type à deux cas, des fonctions paramétrées sur leurs chemins (donc exerçables hors machine), et une jauge de LISIBILITÉ à côté d'une série de valeur ABSENTE
mod comptes_de_transaction; // P10.27-h, P10.26-d, P10.27-y : les REFUS DE TRANSACTION comptés et servis — un `BEGIN` refusé sur l'écrivain (par cause : verrou, refus hors verrou, transaction étrangère ; par journal, sous un plafond), le geste dû d'une passe de fond que la base n'a pas validé (par geste, avec l'étape et la dernière cause), la transaction orpheline vue par la sonde ; un seul auteur pour leur JSON, leur nommage Prometheus et leur `# HELP`
mod metrics; // #51 DAY-2 OPS : self-métriques process-globales + santé par composant + exposition Prometheus
pub(crate) use metrics::*;
mod handlers;
pub(crate) use handlers::system::*; // #51 DAY-2 OPS : healthz/readyz/metrics + system metrics/health/diag + bulletin
pub(crate) use handlers::field_filters::*;
pub(crate) use handlers::knowledge::*; // #46 CRUD knowledge objects (alias/calc/eventtype/tag)
pub(crate) use handlers::datamodels::*; // #47 CRUD data models + Pivot + datasets
pub(crate) use handlers::scheduled_reports::*; // #60 rapports planifiés (dataset -> notifier, masqués par run_as)
pub(crate) use handlers::workflow_actions::*; // #60 workflow actions (navigation + réponse enum-only)
pub(crate) use handlers::playbooks::*;
pub(crate) use handlers::prefs::*; // #62 préférences utilisateur self-scoped (GET/PUT /api/prefs)
pub(crate) use handlers::saved_queries::*; // requêtes GXQL nommées per-user, owner-scoped (CRUD /api/saved-queries)
pub(crate) use handlers::processors::*;
pub(crate) use handlers::admin_ui::*;
pub(crate) use handlers::sources::*; // P11.3-a : inventaire des sources + dérivation « attendue par construction »
pub(crate) use handlers::engagement::*;
pub(crate) use handlers::actions::*;
pub(crate) use handlers::notifiers::*;
pub(crate) use handlers::alerting::*;
pub(crate) use handlers::freshness::*;
pub(crate) use handlers::governance::*; // #59 gouvernance : legal-hold + export ledger + sinks + rôles composables
pub(crate) use handlers::purge::*; // purge explicite d'événements (routes plan/apply, gate PLUME_PURGE_API)
pub(crate) use handlers::fleet::*;
pub(crate) use handlers::hotes_declares::*; // P11.10-a : le verdict d'attente d'un hôte + la surface de déclaration
pub(crate) use handlers::idp::*;
#[cfg(feature = "ai")]
pub(crate) use handlers::ai::*; // #16 couche IA conseil (NL→GXQL) — feature `ai` OFF par défaut -> module ENTIÈREMENT exclu à la compilation
pub(crate) use handlers::index_policies::*; // #49 indexes logiques nommés (rétention/plafonds par index)
pub(crate) use handlers::detection::*;
pub(crate) use handlers::detection_advanced::*;
pub(crate) use handlers::users_lookups::*;
pub(crate) use handlers::tokens::*;
pub(crate) use handlers::dash_ergonomics::*; // #54 library panels / playlists / dashboard snapshots
pub(crate) use handlers::dashboards::*;
pub(crate) use handlers::panneau_resolu::{self, DefinitionExecutee, PorteeLecture, RefBibliotheque}; // P7.13-a : le coffre de la résolution panneau∪bibliothèque
pub(crate) use handlers::panneau_avoue::{self, PanneauCompile}; // P10.5-i : le coffre de la compilation d'un panneau, de `panel_cache`, et de l'horizon avoué
pub(crate) use handlers::connectors::*;
pub(crate) use handlers::destinations::*; // #50 outputs/destinations (forward vers sink externe)
pub(crate) use handlers::threat_intel::*;
pub(crate) use handlers::rba::*;
pub(crate) use handlers::query::*;
pub(crate) use handlers::soql_meta::*; // complétion IDE (schema/templates de la barre Explore)
pub(crate) use handlers::search::*; // handler /api/search (extrait de main.rs, refactor split #25)
pub(crate) use handlers::datasource::*; // #52 plume-as-a-datasource (GXQL-HTTP + Prometheus read + Loki stub)
pub(crate) use handlers::cases::*;
pub(crate) use handlers::caseops::*; // #39 team case-ops
pub(crate) use handlers::incidents::*; // #3 incidents Phase 1 : élévation + runbooks + wizard de steps
pub(crate) use handlers::compliance::*; // #38 mapping de conformité (rollup posture + rapport + normalisation des tags)
pub(crate) use handlers::alerts::*;
pub(crate) use handlers::catalogue_attack::*; // P11.6-c : GET /api/attack/catalogue
pub(crate) use handlers::overview::*;
mod state;
pub(crate) use state::*;
mod surface_publique_du_shell; // P4.13-a : LES SEULS OCTETS QU'UN VISITEUR NON AUTHENTIFIÉ REÇOIT — le document d'entrée, ce qu'il référence directement, et la FERMETURE des imports ES statiques depuis `/app.js`. QUATRE listes EXACTES et DÉRIVÉES (jamais un préfixe : un fichier posé demain sous `web/` ne devient pas public sans décision) lues par l'unique prédicat `est_publique`, recalculées et comparées dans les DEUX SENS par `tests/fermeture_shell_spa.rs` ; la quatrième porte les textes de licence des fontes, que la SIL OFL 1.1 exige de distribuer AVEC les fontes désormais servies publiquement. Sans elles, un déploiement SANS mandataire rend « auth requise » sur la racine et l'écran de login ne peut jamais s'afficher
// PAS de ré-export glob : depuis la reprise, l'unique porte d'entrée du module est le prédicat
// `surface_publique_du_shell::est_publique`, appelé sous son chemin complet par ses DEUX lecteurs
// (`auth_guard` et `budget_du_shell_public`). Un glob rendrait de nouveau les quatre listes lisibles
// sans les nommer, et c'est exactement ce qui laisse deux mécanismes en lire deux sous-ensembles.
mod budget_du_shell_public; // P4.13-a (reprise) : CE QUE LA PORTE OUVERTE COÛTE, ET SA BORNE. Ouvrir le shell a fait passer le prix d'un anonyme de 12 octets / 0,21 ms d'UC à 1,9 Mio / ~6,5 ms de `gzip` par requête (mesuré) ; les plafonds de `rate_limit` avaient été dimensionnés sur l'ancien prix. Deux seaux d'OCTETS à fenêtre de 10 s — par IP RÉELLE (`real_client_ip`, donc par analyste et non par grappe en k3s) et global — lus par `rate_limit` sur le MÊME prédicat de surface publique que la porte de `auth_guard`. Un 304 de revalidation ne porte aucun corps, donc ne consomme rien : la borne ne pèse que sur l'abus
mod auth;
pub(crate) use auth::*;
mod session;
mod secret_des_gestes; // P10.24-m : LE SECRET DES GESTES — une preuve qu'une session seule ne porte pas, exigée (avec le droit) avant les gestes qui posent un accès persistant ; empreinte argon2id lue dans `PLUME_GESTURE_SECRET_FILE`, relue à chaque geste, refus nommé sans elle
pub(crate) use session::*;
mod rbac;
pub(crate) use rbac::*;
mod acces_observe; // P11.5-c : L'INVENTAIRE DES COMPTES QUI ACCÈDENT — un compte d'annuaire externe n'a aucune ligne dans la table des comptes et n'apparaissait donc nulle part, alors qu'il administrait ; ici la provenance est DÉRIVÉE (méthode + existence locale), le rôle effectif et la date de vue sont consignés, aucun secret n'entre, l'écriture est débouncée et la table plafonnée
mod scim; // #59 SCIM 2.0 : provisioning/deprovisioning IdP (bearer scim_token, control-plane), mode 1 only
pub(crate) use scim::*;
mod idp;
pub(crate) use idp::*;
#[cfg(feature = "ai")]
mod ai; // #16 couche IA CONSEIL (advisory) : provider HTTP (feature `ai`) + garde cloud/budget ; NL→GXQL. Exclu du build DÉFAUT.
mod tenants;
pub(crate) use tenants::*;
mod server;
pub(crate) use server::*;



fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// CONC-3 — garde RAII de transaction sur l'écrivain PROCESS-GLOBAL. `Txn::begin` exécute `BEGIN IMMEDIATE` ;
/// le `Drop` exécute `ROLLBACK` SAUF si `.commit()` a été appelé. parking_lot ne POISONNE pas un mutex sur
/// panic, et CatchPanicLayer transforme un panic de handler en 500 : sans ce garde, un panic entre `BEGIN` et
/// le terminateur (COMMIT/ROLLBACK) laisserait la connexion partagée BLOQUÉE dans une transaction ouverte ->
/// TOUTES les écritures suivantes échoueraient (« cannot start a transaction within a transaction »). Le garde
/// existe AVANT le corps faillible -> un panic/return anticipé rejoue proprement un ROLLBACK au déroulage.
pub(crate) struct Txn<'c> {
    conn: &'c Connection,
    committed: bool,
}

impl<'c> Txn<'c> {
    /// Ouvre une transaction `IMMEDIATE`. Err = verrou base indisponible (BEGIN a échoué) : rien n'est ouvert.
    pub(crate) fn begin(conn: &'c Connection) -> rusqlite::Result<Self> {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Txn { conn, committed: false })
    }
    /// Valide (COMMIT). Consomme le garde : plus aucun ROLLBACK au Drop (succès). Sur échec de COMMIT, le
    /// garde retombe dans son Drop -> ROLLBACK best-effort (jamais de transaction demi-ouverte).
    pub(crate) fn commit(mut self) -> rusqlite::Result<()> {
        self.conn.execute_batch("COMMIT")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK"); // best-effort : libère TOUJOURS l'écrivain global
        }
    }
}

fn load_config() -> HashMap<String, String> {
    // Plume CANONICAL (PLUME_-only) : chemin via PLUME_CONFIG uniquement (aucun fallback hérité).
    // Lecture directe (pas via cfg()) : cfg() dépend de load_config() (chicken-and-egg).
    let path = std::env::var("PLUME_CONFIG")
        .unwrap_or_else(|_| "/etc/plume/plume.conf".into());
    let mut m = HashMap::new();
    if let Ok(content) = std::fs::read_to_string(&path) {
        for line in content.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                m.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
            }
        }
    }
    m
}

/// `P10.7-g` (lot 101) — L'AIGUILLEUR DIT D'OÙ VIENT LA VALEUR (`environment`, `configuration`, `default`). C'est le site
/// UNIQUE de lecture d'environnement à clé non littérale de ce fichier (`SITES_LECTURE_ENV_NON_LITTERALE`) : la
/// provenance se lit ICI, jamais par une seconde lecture d'environnement ailleurs.
fn cfg_lu(m: &HashMap<String, String>, key: &str, default: &str) -> (String, &'static str) {
    // Plume CANONICAL (PLUME_-only) : la clé est `PLUME_*`. Aucun fallback hérité.
    // Ordre : env PLUME_* > conf PLUME_* > défaut.
    if let Ok(v) = std::env::var(key) {
        return (v, "environment"); // 1. env PLUME_*
    }
    if let Some(v) = m.get(key) {
        return (v.clone(), "configuration"); // 2. conf PLUME_*
    }
    (default.to_string(), "default") // 3. défaut
}

fn cfg(m: &HashMap<String, String>, key: &str, default: &str) -> String {
    cfg_lu(m, key, default).0
}

/// SECRET-PROVIDER PHASE 1 — lecture PURE et TESTABLE d'un secret depuis un FICHIER monté RO (secret mount),
/// modèle EXACT de `crypto::db_key_from_file`. VERBATIM, **aucun strip** : le MÊME secret alimente et
/// l'ancien env `{key}` (via `env::var`, qui ne retire rien) et ce fichier (projection brute du Secret,
/// byte-pour-byte identique — k8s n'ajoute aucun `\n`). Retirer un `\n` final fabriquerait une divergence
/// file≠env au cutover -> on lit les octets TELS QUELS => `file == env` par construction. Seules validations :
/// non-UTF8 -> Err, 0 octet -> Err (fail-closed), exactement comme `env::var(..).filter(|k| !k.is_empty())`
/// rejette "". NE JOURNALISE JAMAIS le contenu (les messages ne portent que le CHEMIN, non-secret).
fn read_secret_file(path: &str) -> Result<String, String> {
    // PHASE 2 — DÉLÉGUÉ à `guatx_core::secret::FileProvider` (les OCTETS EXACTS y ont été DÉPLACÉS,
    // byte-identiques). Politique STRICTE (= comportement historique de `read_secret_file`) : toute
    // issue sans valeur -> `Err` (l'appelant `cfg_secret`/`db_key` exit(78)). `NotFound` (absent OU
    // vide 0-octet) et `Unreadable` (perm/I/O) -> tous deux `Err` comme avant (l'ancien code ne
    // distinguait pas absent de perm : tout `std::fs::read` en échec -> `illisible ({e})`).
    use guatx_core::secret::{SecretError, SecretOutcome, SecretProvider, SecretRef};
    match guatx_core::secret::FileProvider.get(&SecretRef::file(path)) {
        Ok(SecretOutcome::Present(v)) => Ok(v.into_string()), // VERBATIM
        Ok(SecretOutcome::NotFound) => Err("absent ou vide".to_string()),
        Err(SecretError::Unreadable(e)) => Err(format!("illisible ({e})")),
        Err(SecretError::Malformed(_)) => Err("contenu non-UTF8".to_string()),
        Err(SecretError::Backend(e)) => Err(e), // inatteignable pour file: ; conservé par exhaustivité
    }
}

/// SECRET-PROVIDER PHASE 1 — résout un secret applicatif SOIT depuis un FICHIER monté RO (`{key}_FILE`,
/// PRÉFÉRÉ ; le secret ne transite alors plus par /proc/<pid>/environ / `kubectl exec` / `ps e` / crash-dump /
/// spec du pod), SOIT depuis l'env/conf `{key}` (REPLI rétrocompat -> comportement v116 INCHANGÉ tant que
/// `{key}_FILE` n'est pas posé). Généralisation stricte de `crypto::db_key()` aux autres secrets
/// (PLUME_PASS_HASH, PLUME_SSO_HEADER_SECRET, PLUME_NOTIFY_NTFY_TOKEN).
///
/// FAIL-CLOSED : si `{key}_FILE` est posé (non-vide) mais que le fichier est absent/illisible/non-UTF8/VIDE ->
/// on REFUSE de démarrer (exit 78, EX_CONFIG) plutôt que de retomber EN SILENCE sur l'env (qui pourrait être
/// absent -> secret vide -> SSO ouvert par défaut / notif muette / hash admin vide = MODE SETUP). Miroir exact
/// du fail-closed de `db_key()`. `{key}_FILE` non posé -> `cfg(key)` (env > conf > "") -> parité v116 stricte.
/// PHASE 2 — ChainResolver : dispatch d'un `SecretRef` sur le provider de son schéma, renvoyant l'issue
/// NEUTRE (`SecretOutcome`/`SecretError`). La POLITIQUE fail-closed/setup/clair est appliquée par
/// l'adaptateur APPELANT (cf. `resolve_ref_strict`/`resolve_ref_setup_safe`), pas ici. Schémas :
///   - `file:` (+ chemin NU « unscheme » -> file:, rétrocompat `{KEY}_FILE`/`{KEY}_REF`) — VERBATIM ;
///   - `env:`  — `env::var` filter-vide, ATTEIGNABLE UNIQUEMENT via un `env:` EXPLICITE (jamais un
///               défaut silencieux -> pas de secret happé depuis /proc/environ par accident) ;
///   - `literal:` — valeur directe ;
///   - `vault:` — HTTP KV-v2 (`crypto::VaultProvider`, généralise l'ancien `data.data.key` -> `#field`).
/// Schéma reconnu mais non géré ici -> `Backend` (fail-closed). NB : le `vault:` PAR ENV-PROJECTION de
/// l'overlay (caller-4) est une forme DISTINCTE, câblée dans `overlays_oac::resolve_secret_ref` (pas ici).
fn resolve_ref_outcome(
    r: &guatx_core::secret::SecretRef,
) -> Result<guatx_core::secret::SecretOutcome, guatx_core::secret::SecretError> {
    use guatx_core::secret::{SecretError, SecretProvider};
    match r.scheme() {
        "file" | "" => guatx_core::secret::FileProvider.get(r), // chemin nu -> file: (rétrocompat)
        "env" => guatx_core::secret::EnvProvider.get(r),
        "literal" => guatx_core::secret::LiteralProvider.get(r),
        "vault" => crypto::VaultProvider.get(r), // HTTP KV-v2 (#field)
        other => Err(SecretError::Backend(format!("schéma inconnu '{other}:'"))),
    }
}

/// PHASE 2 — adaptateur STRICT (politique de `cfg_secret`/`db_key`) : `Present` -> valeur ; `NotFound` /
/// `Unreadable` / `Malformed` / `Backend` -> `exit(78)` (EX_CONFIG, fail-closed — JAMAIS avalé en ""). Le
/// `label`+`refstr` sont journalisés (non-secret) ; la matière n'apparaît JAMAIS.
fn resolve_ref_strict(label: &str, refstr: &str) -> String {
    use guatx_core::secret::SecretOutcome;
    let r = guatx_core::secret::SecretRef::parse(refstr);
    match resolve_ref_outcome(&r) {
        Ok(SecretOutcome::Present(v)) => v.into_string(),
        Ok(SecretOutcome::NotFound) => {
            eprintln!("[FATAL] {label}={refstr} : source absente/vide — refus de démarrer (fail-closed)");
            std::process::exit(78);
        }
        Err(e) => {
            eprintln!("[FATAL] {label}={refstr} : {e} — refus de démarrer (fail-closed)");
            std::process::exit(78);
        }
    }
}

/// PHASE 2 — adaptateur SETUP-SAFE (politique de `cfg_secret_optional`, réservé `PLUME_PASS_HASH`) :
/// `Present` -> valeur ; `NotFound` -> `""` (mode setup légitime, PAS d'exit) ; `Unreadable`/`Malformed`/
/// `Backend` (source PRÉSENTE mais cassée) -> `exit(78)` (NE retombe PAS en setup — sinon re-bootstrap
/// d'auth CRITIQUE).
fn resolve_ref_setup_safe(label: &str, refstr: &str) -> String {
    use guatx_core::secret::SecretOutcome;
    let r = guatx_core::secret::SecretRef::parse(refstr);
    match resolve_ref_outcome(&r) {
        Ok(SecretOutcome::Present(v)) => v.into_string(),
        Ok(SecretOutcome::NotFound) => String::new(), // absent/vide -> "" -> mode setup
        Err(e) => {
            eprintln!(
                "[FATAL] {label}={refstr} : {e} — source PRÉSENTE mais cassée ; refus de démarrer \
                 (fail-closed ; NE retombe PAS en mode setup)"
            );
            std::process::exit(78);
        }
    }
}

fn cfg_secret(conf: &HashMap<String, String>, key: &str) -> String {
    // PHASE 2 (ADDITIF) : `{key}_REF` accepte N'IMPORTE QUEL SecretRef (env:/file:/literal:/vault:) et
    // GAGNE sur `{key}_FILE`/`{key}` s'il est posé. NON posé -> chemin v116 INCHANGÉ ci-dessous (default
    // path byte-identique). Politique STRICTE (fail-closed exit78), MÊME que le repli fichier.
    let ref_key = format!("{key}_REF");
    let refstr = cfg(conf, &ref_key, "");
    if !refstr.is_empty() {
        return resolve_ref_strict(&ref_key, &refstr);
    }
    let file_key = format!("{key}_FILE");
    let path = cfg(conf, &file_key, "");
    if !path.is_empty() {
        match read_secret_file(&path) {
            Ok(v) => return v,
            Err(e) => {
                // NE PAS journaliser le secret ; seulement le chemin + la nature de l'erreur.
                eprintln!(
                    "[FATAL] {file_key}={path} {e} — refus de démarrer (fail-closed ; ne retombe PAS sur {key} env)"
                );
                std::process::exit(78); // EX_CONFIG — même code que le fail-closed de db_key()
            }
        }
    }
    cfg(conf, key, "") // repli rétrocompat : env `{key}` > conf > "" (comportement v116)
}

/// SECRET-PROVIDER PHASE 1 (v118) — RÉSULTAT PUR & TESTABLE de la lecture setup-safe d'un secret OPTIONNEL
/// depuis un fichier monté RO. Réservé au SEUL `PLUME_PASS_HASH` (cf. `cfg_secret_optional`).
/// Distingue les 3 issues sécurité-critiques (assert le VARIANT en test, pas l'exit process) :
enum SetupSecret {
    NotSet,             // pas de secret -> "" -> MODE SETUP légitime (fichier ABSENT ou VIDE)
    Value(String),      // secret présent (fichier lisible non-vide) -> valeur VERBATIM (aucun strip)
    FailClosed(String), // fichier PRÉSENT mais cassé (perm/non-UTF8) -> l'appelant exit 78 ; message = CHEMIN + nature (JAMAIS le contenu)
}

/// Lecture SETUP-SAFE d'un fichier-secret (variante de `read_secret_file` pour un secret OPTIONNEL).
/// CRUX SÉCURITÉ : `PLUME_PASS_HASH` ABSENT est un état LÉGITIME (premier boot = MODE SETUP, le boot teste
/// `pass.is_empty()`) — on ne peut donc PAS traiter « fichier absent » en fail-closed comme SSO/ntfy. MAIS un
/// fichier PRÉSENT-MAIS-CASSÉ qui retomberait en mode setup serait un CONTOURNEMENT D'AUTH CRITIQUE (n'importe
/// qui re-bootstrappe l'admin). On DISTINGUE donc explicitement « absent » de « présent-mais-illisible » :
///   - ABSENT (`ErrorKind::NotFound`)              -> `NotSet`     (mode setup OK, PAS d'exit)  [mount k8s `optional: true` ⇒ Secret absent ⇒ fichier absent]
///   - VIDE (0 octet)                              -> `NotSet`     (hash vide = pas de hash -> mode setup OK ; miroir de `env::var(..).filter(!is_empty)`)
///   - PRÉSENT & lisible & non-vide                -> `Value(..)`  (hash VERBATIM, exactement comme `read_secret_file`)
///   - PRÉSENT mais illisible (perm/autre I/O)     -> `FailClosed` (fail-closed — NE retombe PAS en setup)
///   - PRÉSENT mais contenu non-UTF8               -> `FailClosed` (idem)
/// NE JOURNALISE JAMAIS le contenu (le message ne porte que le CHEMIN, non-secret).
fn read_secret_file_setup_safe(path: &str) -> SetupSecret {
    // PHASE 2 — DÉLÉGUÉ au MÊME `guatx_core::secret::FileProvider` que `read_secret_file` (byte-exact),
    // mais avec la politique SETUP-SAFE : `NotFound` (absent OU vide) -> `NotSet` (mode setup légitime,
    // PAS d'exit) ; `Unreadable`/`Malformed` (fichier PRÉSENT mais cassé) -> `FailClosed` (l'appelant
    // exit 78 ; NE retombe PAS en setup — sinon re-bootstrap d'auth CRITIQUE). La distinction ABSENT vs
    // PRÉSENT-MAIS-CASSÉ (triple-guard PASS_HASH) est portée par `FileProvider` (`NotFound` ≠ `Err`).
    use guatx_core::secret::{SecretError, SecretOutcome, SecretProvider, SecretRef};
    match guatx_core::secret::FileProvider.get(&SecretRef::file(path)) {
        Ok(SecretOutcome::Present(v)) => SetupSecret::Value(v.into_string()), // VERBATIM
        Ok(SecretOutcome::NotFound) => SetupSecret::NotSet,                   // absent OU vide -> setup OK
        Err(SecretError::Unreadable(e)) => SetupSecret::FailClosed(format!("illisible ({e})")),
        Err(SecretError::Malformed(_)) => SetupSecret::FailClosed("contenu non-UTF8".to_string()),
        Err(SecretError::Backend(e)) => SetupSecret::FailClosed(e), // inatteignable pour file:
    }
}

/// SECRET-PROVIDER PHASE 1 (v118) — résout un secret OPTIONNEL (`PLUME_PASS_HASH`) en mode SETUP-SAFE.
/// DIFFÈRE de `cfg_secret` (SSO/ntfy, strictement fail-closed) : l'absence du secret est LÉGITIME (mode setup).
///   - `{key}_FILE` posé  -> lecture setup-safe (`read_secret_file_setup_safe`) : absent/vide -> "" (setup) ;
///     présent-lisible -> hash verbatim ; présent-illisible/non-UTF8 -> exit(78) (fail-closed, PAS de setup).
///   - `{key}_FILE` non posé -> repli env `{key}` > conf > "" (parité v116/v117 STRICTE, mode setup préservé).
/// Retourne "" pour « pas de hash » -> le boot (`pass.is_empty()`) bascule alors en MODE SETUP.
fn cfg_secret_optional(conf: &HashMap<String, String>, key: &str) -> String {
    // PHASE 2 (ADDITIF) : `{key}_REF` accepte N'IMPORTE QUEL SecretRef, politique SETUP-SAFE (NotFound ->
    // "" -> setup ; source PRÉSENTE-mais-cassée -> exit78, NE retombe PAS en setup). NON posé -> chemin
    // v118 INCHANGÉ ci-dessous (default path byte-identique).
    let ref_key = format!("{key}_REF");
    let refstr = cfg(conf, &ref_key, "");
    if !refstr.is_empty() {
        return resolve_ref_setup_safe(&ref_key, &refstr);
    }
    let file_key = format!("{key}_FILE");
    let path = cfg(conf, &file_key, "");
    if !path.is_empty() {
        return match read_secret_file_setup_safe(&path) {
            SetupSecret::Value(v) => v,            // hash réel (fichier présent, lisible, non-vide)
            SetupSecret::NotSet => String::new(),  // absent OU vide -> "" -> MODE SETUP (surtout PAS exit)
            SetupSecret::FailClosed(what) => {
                // Fichier PRÉSENT mais cassé : refuser de démarrer plutôt que de retomber en mode setup
                // (retomber = laisser n'importe qui re-bootstrapper l'admin = contournement d'auth CRITIQUE).
                // NE PAS journaliser le secret ; seulement le chemin + la nature de l'erreur.
                eprintln!(
                    "[FATAL] {file_key}={path} {what} — fichier PRÉSENT mais illisible ; refus de démarrer \
                     (fail-closed ; NE retombe PAS en mode setup — sinon re-bootstrap d'auth possible)"
                );
                std::process::exit(78); // EX_CONFIG — même code que cfg_secret()/db_key()
            }
        };
    }
    // `{key}_FILE` non posé -> repli env `{key}` > conf > "" (v116/v117 ; "" = pas de hash -> mode setup).
    cfg(conf, key, "")
}

/// MODE MULTI-TENANT (#2, décision D2) — DÉFAUT 0 = comportement SMB STRICTEMENT identique à aujourd'hui
/// (control-plane jamais ouvert, tenant unique `default` = /data/plume.db, auth/ingest/query inchangés).
/// =1 active le control-plane + le routing per-tenant. INVARIANT ABSOLU : en mode 0, TOUT est identique.
/// NB (#2a-2a) : la couche IDENTITÉ & CATALOGUE du mode 1 est construite mais INERTE — les handlers data
/// lisent ENCORE st.db (la data-isolation par tenant est PENDING #2a-2b) -> NE PAS activer =1 en prod
/// tant que #2a-2b n'est pas livré (sinon 2 tenants partageraient la même base de données).
fn multi_tenant_enabled(conf: &HashMap<String, String>) -> bool {
    cfg(conf, "PLUME_MULTI_TENANT", "0") == "1"
}

// MODE ENGAGEMENT AUTORISÉ (pentest natif) — DÉFAUT off (mode 0 SMB/prod inchangé, même discipline que
// PLUME_MULTI_TENANT). `engagement_enabled_in` = forme PURE (testable) ; `engagement_enabled` lit le drapeau
// atomique POSÉ AU BOOT (set_engagement_mode), lu sur le chemin chaud d'ingest/ban SANS load_config. Off ->
// TOUT le sous-système est INERTE (index scope VIDE, tag/guard/endpoint no-op) => ingest/ban BYTE-IDENTIQUES.
fn engagement_enabled_in(conf: &HashMap<String, String>) -> bool {
    cfg(conf, "PLUME_ENGAGEMENT_MODE", "0") == "1"
}
static ENGAGEMENT_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn engagement_enabled() -> bool {
    ENGAGEMENT_ON.load(std::sync::atomic::Ordering::Relaxed)
}
fn set_engagement_mode(on: bool) {
    ENGAGEMENT_ON.store(on, std::sync::atomic::Ordering::Relaxed);
}
/// Fenêtre MAX d'un engagement (secondes) — plafond dur du window_end (auto-expiry : jamais d'exemption sans
/// fin). Défaut 24 h. Configurable via PLUME_ENGAGEMENT_MAX_WINDOW (borné >0).
fn engagement_max_window_s(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_ENGAGEMENT_MAX_WINDOW", "86400").parse::<i64>().ok().filter(|&n| n > 0).unwrap_or(86400)
}

// ---- #1b ADMINISTRATION UI : rétention éditable (Partie A) + inventaire/métadonnées sources (Partie B) ----
// TOUT ce bloc est DISPLAY/CONFIG-only : aucune valeur ne coupe l'ingestion ni ne pilote l'hôte. L'ingest
// (ingest_post/ingest_journal_post) reste INSERT OR IGNORE INCONDITIONNEL.

/// Champs de rétention éditables. (setting_key == clé JSON de l'API, env_key PLUME_*, défaut, plancher, plafond).
/// PLANCHER = borne DURE anti-effacement (correctifs H1/M6) : event≥7j (l'audit SOC-visible `plume-config`
/// survit à toute baisse), alert≥30j, snapshot/metric≥7j, raw≥24h. Appliqué À L'ÉCRITURE (PUT clamp) ET À
/// L'APPLICATION (retention_run) : une baisse destructive ne peut jamais descendre sous le plancher, quelle
/// que soit la provenance de la valeur (UI setting, env, conf, défaut).
const RETENTION_FIELDS: [(&str, &str, i64, i64, i64); 5] = [
    ("retention_days", "PLUME_RETENTION_DAYS", 30, 7, 3650),
    ("snapshot_days", "PLUME_SNAPSHOT_DAYS", 30, 7, 3650),
    ("alert_days", "PLUME_ALERT_DAYS", 90, 30, 3650),
    ("metric_days", "PLUME_METRIC_DAYS", 90, 7, 3650),
    ("metric_raw_hours", "PLUME_METRIC_RAW_HOURS", 48, 24, 8760),
];

// `P4.9-a` — CE QUE CHAQUE LEVIER PURGE RÉELLEMENT EST DÉCLARÉ **AILLEURS, ET UNE SEULE FOIS** :
// `handlers::panneau_avoue::FAMILLES_DE_RETENTION` porte la relation table -> clé -> UNITÉ, dérivée
// des ordres de suppression eux-mêmes.
//
// UNE SECONDE TABLE A EXISTÉ ICI QUELQUES HEURES, LE 2026-09-04, ET ELLE EST RETIRÉE. Elle disait la
// même chose en moins riche (sans les unités), et deux déclarations d'une même relation dérivent :
// c'est exactement le défaut fermé par `P8.9-n` la veille, reproduit par la main qui venait de le
// fermer. La garde lit donc la déclaration UNIQUE et la confronte au CODE des deux sites qui
// suppriment — la passe de rétention et le vieillissement vers le tier froid.

/// Résout la valeur COURANTE d'une clé de rétention par la MÊME chaîne que l'application (correctif H2) :
/// setting(scope='global',key) si présent&parsable -> sinon cfg (env PLUME_* > conf > défaut) -> clamp[plancher,plafond].
/// Utilisé À LA FOIS par retention_run (la BDD gagne, hot-reload) ET par les GET/preview -> jamais un défaut
/// codé en dur divergent (sinon une baisse destructive se déguiserait en hausse rassurante).
/// `P10.7-g` (lot 101) — LE RÉSOLVEUR DIT D'OÙ VIENT LA VALEUR (`setting` écrite, `environment`, `configuration`,
/// `default`) ET SI LA VALEUR ÉCRITE N'A PAS PU ÊTRE LUE. La valeur rendue est toujours celle que la purge
/// appliquera (même chaîne) ; ce qui manquait était la provenance, et la différence entre « rien d'écrit » et
/// « pas pu lire ce qui est écrit ».
/// `P10.20-b` — UNE VALEUR PRÉSENTE MAIS NON ENTIÈRE (« 365.0 », « », « 30j ») EST ILLISIBLE, pas absente : avant, elle
/// rendait `Ok(None)` et tombait sur env/conf/défaut sans rien dire — la passe de rétention purgeait au défaut (200 j de
/// données sous un réglage écrit à 365.0 : purgées à 30 j). Seule l'ABSENCE de ligne rend le repli. La cause ne cite que
/// l'erreur d'analyse (vocabulaire fermé de la bibliothèque standard), jamais la valeur : elle sert d'étiquette de compte.
fn setting_days_lu(conn: &Connection, conf: &HashMap<String, String>, skey: &str, env_key: &str, d: i64, floor: i64, ceil: i64) -> (i64, &'static str, Option<String>) {
    let ecrite: Result<Option<i64>, String> =
        match conn.query_row("SELECT value FROM setting WHERE scope='global' AND key=?1", params![skey], |r| r.get::<_, String>(0)) {
            Ok(s) => s.trim().parse::<i64>().map(Some).map_err(|e| format!("valeur écrite non entière : {e}")),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        };
    if let Ok(Some(v)) = ecrite {
        return (v.clamp(floor, ceil), "setting", None);
    }
    let illisible = ecrite.err();
    let (brut_s, provenance) = cfg_lu(conf, env_key, &d.to_string());
    let brut: i64 = brut_s.parse().unwrap_or(d);
    (brut.clamp(floor, ceil), provenance, illisible)
}

/// `P10.20-b` (vague AR) — LA VALEUR EFFECTIVE, OU LA CAUSE QUI DIT QU'ELLE N'A PAS ÉTÉ LUE. Même chaîne
/// (`RETENTION_FIELDS` puis `setting_days_lu`) que l'ancienne `retention_effective`, mais le troisième champ n'est plus
/// jeté : une ligne `setting` présente et illisible (valeur non entière, BLOB, lecture refusée) rend `Err(cause)` au lieu
/// du repli env/conf/défaut. Les lecteurs hors de la passe (routes, bannière, sonde, reparse) ne fabriquent donc plus une
/// borne sur une valeur que l'admin n'a pas écrite. Une clé absente de `RETENTION_FIELDS` rend `Ok(0)`.
/// `P10.20-b` (vague AS) — `retention_effective` (et `setting_days`, qui ne servait qu'elle) sont RETIRÉES : leurs trois
/// derniers appelants (frontière froide de `/api/query`, de `/api/export` et du pivot) lisent par cette fonction.
fn retention_effective_lue(conn: &Connection, conf: &HashMap<String, String>, skey: &str) -> Result<i64, String> {
    for (k, env_key, d, floor, ceil) in RETENTION_FIELDS {
        if k == skey {
            return match setting_days_lu(conn, conf, k, env_key, d, floor, ceil) {
                (_, _, Some(illisible)) => Err(illisible),
                (jours, _, None) => Ok(jours),
            };
        }
    }
    Ok(0)
}

// Sources attendues par construction : DÉRIVÉES dans `handlers/sources.rs` (P11.3-a) — la liste
// énumérée `KNOWN_EXTRA_SOURCES` qui vivait ici est retirée (six sources livrées par ce dépôt y manquaient).

















// ---------- form-login : cookie de session signé HMAC + CSRF (4e méthode d'auth, ADDITIVE) ----------
// Cette section n'altère AUCUN chemin existant (Basic/SSO/Bearer) : elle AJOUTE une méthode d'auth.
// HMAC-SHA256 implémenté sur le crate `sha2` déjà présent (aucune dépendance ajoutée).














// ---------- handlers ----------





// soql_tokenize : SUPPRIMÉ (P1-H3) — copie locale byte-identique de guatx_core::soql::soql_tokenize.
// Les sites d'appel utilisent désormais directement guatx_core::soql::soql_tokenize.

/// Re-colle un filtre `champ op valeur` éclaté par des espaces (`source = "x"` -> `source="x"`),
/// pour tolérer la syntaxe SQL habituelle. Fusionne `<ident> <op…>` et tout jeton finissant par un
/// opérateur (= : ! < > ~) avec le jeton suivant. Un terme libre sans opérateur reste intact.
/// Copie locale du helper de guatx_core::soql (parité shadow / chemin /api/search, pas de churn cross-crate).
fn soql_glue_spaced_ops(tokens: Vec<String>) -> Vec<String> {
    fn is_op(c: char) -> bool { matches!(c, '=' | ':' | '!' | '<' | '>' | '~') }
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let mut t = tokens[i].clone();
        i += 1;
        let bare = !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if bare && i < tokens.len() && tokens[i].starts_with(is_op) { t.push_str(&tokens[i]); i += 1; }
        if t.ends_with(is_op) && i < tokens.len() { t.push_str(&tokens[i]); i += 1; }
        out.push(t);
    }
    out
}

fn soql_ident_ok(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}
// soql_esc / soql_qid : SUPPRIMÉS (P1-H3) — copies locales byte-identiques de
// guatx_core::soql::soql_esc et guatx_core::soql::soql_qid. Sites d'appel fully-qualifiés.

// =====================================================================================
// INDEX EXPRESSION SUR `fields` (Phases 2 & 3) — état mémoire + canonicalisation.
//
// Le planner SQLite n'utilise un `CREATE INDEX ... ON event(json_extract(fields,'$.X'))`
// QUE si la requête émet EXACTEMENT la même expression texte `json_extract(fields,'$.X')`
// (mêmes guillemets simples, même casse, pas d'espace). HOT_FIELDS + le cache auto-index
// pilotent la garde anti-CAST de soql_filter_field (cf. soql_changes). Tout ici est en
// MÉMOIRE — jamais de DB sur le chemin chaud de compilation/lecture.
// =====================================================================================

// =====================================================================================
//  CIM — Common Information Model (contrat EXPLICITE, versionné) — Slice #7, pièce 1.
// -------------------------------------------------------------------------------------
//  Formalise le contrat IMPLICITE sur lequel TOUTE détection compose déjà : la ligne
//  canonique `EventRow` (ts,source,category,severity,message,host,src_ip,dst_ip,url,dedup,
//  fields,engagement_id,origin,env_id) + le vocabulaire NEUTRE de `category` (produit par
//  fgt_category / parser.rs / les collecteurs, consommé par les règles `category=…`).
//  ⚠️ NE CHANGE AUCUN comportement runtime : mise au propre (SOURCE UNIQUE DE VÉRITÉ) de ce
//  que le code émet/consomme déjà. Miroir humain : docs/CIM.md ; miroir machine :
//  config.d/cim/cim.v1.json (le test `cim_contract_is_self_consistent_and_matches_schema`
//  interdit toute dérive entre les trois).
//  ⚠️ ANTI-ANGLE-MORT : le CIM est PARSE/MAP/ENRICH — JAMAIS un DROP. Reconnaître une
//  category ne supprime rien ; une category hors-taxonomie est ACCEPTÉE (ingest inchangé) et
//  seulement SIGNALÉE (warn), jamais rejetée. Toute réduction de collecte passe par les
//  whitelists (#10 / /api/sources/settings, audit sev 3), pas par le CIM.
// =====================================================================================







// ================================================================================================
// COUCHE IDENTITÉ & CATALOGUE MULTI-TENANT (#2a-2a) — INERTE EN MODE 0.
//
// Modèle (décision D1, hybride 3a) : CRYPTO PAR TENANT. Le FICHIER SQLCipher EST le tenant (1 base +
// 1 clé par tenant) ; il N'Y A PAS de colonne tenant_id (seul `env_id` est row-level, pour les
// environnements DANS un tenant). Le control-plane est une base SÉPARÉE (`plume-control.db`, sa propre
// clé) qui porte le catalogue (tenant/user/grant/token) — jamais exposée à un tenant.
//
// Cette phase construit l'IDENTITÉ (routing token->tenant + auth) et le
// CATALOGUE (control-plane + TenantDbManager). Elle NE rewire PAS encore les handlers data vers le
// handle par-tenant : c'est #2a-2b (les handlers data lisent ENCORE st.db). Donc le mode 1 n'est PAS
// fonctionnel end-to-end -> à NE PAS activer en prod tant que #2a-2b n'est pas livré.
//
// INVARIANT ABSOLU : mode 0 (PLUME_MULTI_TENANT absent/0) => control-plane JAMAIS ouvert, TenantDbManager
// en passthrough EXACT (un tenant `default` = (PLUME_DB, PLUME_DB_KEY) = st.db/st.db_path), identité lue
// de la base unique EXACTEMENT comme avant. Zéro changement de comportement.
// ================================================================================================








// ================================================================================================
// ONBOARDING / DESTRUCTION TENANT (#2a-3) — MÉCANISME (pas d'UI, pas de route HTTP). API interne
// consommée plus tard par #2c. Mode 0 (control=None) -> erreur (rien à provisionner sur la base unique).
// ================================================================================================








// ================================================================================================
// ROUTING REQUÊTE PAR TENANT (#2a-2b) — accesseurs par-requête + ingest fail-closed (R8).
//
// req_db/req_db_path routent le CHEMIN REQUÊTE (handlers data + ingest) vers la base du tenant COURANT
// (AuthUser.tenant, résolu par auth_guard). INVARIANT ABSOLU : mode 0 (multi_tenant=false / control=None)
// => req_db == st.db et req_db_path == st.db_path (tenant `default`) -> comportement STRICTEMENT identique.
// Mode 1 => TenantDbManager.handle_for / resolve. Le guard renvoie 403 quand le tenant n'est pas
// RÉSOLVABLE, mais ce n'est plus la seule cause d'indisponibilité : `handle_for` refuse aussi une base
// tenant dont le SCHÉMA n'est pas celui attendu (contrat `prepare_schema`), et ce cas-là n'est pas vu
// par le guard. Le repli de `req_db` n'est donc plus « la base opérateur `default` » — c'était une
// écriture chez un AUTRE tenant : c'est une base CUL-DE-SAC en mémoire `query_only` (cf.
// `unavailable_tenant_db`), où toute écriture et toute lecture échouent bruyamment.
//
// #2a-2c (FAIT, PAS un vecteur de fuite) : les JOBS DE FOND (run_due_rules / run_playbooks / retention_run /
// rollup_events / materialize_banned_ip / cache_refresh_all_panels / freshness périodique)
// ITÈRENT désormais les tenants actifs via `for_each_active_tenant` (ci-dessous) : chaque tenant reçoit
// l'évaluation de SES règles, SA rétention (lue de SA base), SES rollups. Mode 0 = une seule itération
// `default`=st.db (cadence + comportement STRICTEMENT identiques) ; itération SÉQUENTIELLE (pas de fan-out,
// budget 2 Go) ; SKIP fail-closed d'un tenant à clé non résoluble (jamais de repli sur `default`). C'est de
// la complétude du mode 1 (les règles/rollups d'un tenant client tournent). La frontière de CLÉ PAR TENANT,
// elle, est posée par #2a-3 :
// resolve() enregistre (db_path -> clé du tenant) et read_conn_open applique CETTE clé (registre keyé
// db_path), le writer (handle_for) ouvre déjà avec la clé résolue -> chaque base tenant s'ouvre avec SA
// clé, FAIL-CLOSED (clé non résoluble -> resolve None -> aucune ouverture avec une clé par défaut). Mode 0
// (base unique jamais enregistrée) -> read_conn_open retombe sur db_key()/PLUME_DB_KEY = IDENTIQUE.
// ================================================================================================


















// ================================================================================================
// RBAC MULTI-TENANT (#2b, spec §B.3/B.5, décision D3) — parsing SSO groupes->tenant+rôle+superadmin,
// résolution du RÔLE PER-TENANT du user pour le tenant courant, et super-admin cross-tenant AUDITÉ
// (lecture double-ledger + marqueur `plume-operator-access` non désactivable ; écriture = break-glass).
// INVARIANT ABSOLU : ces fonctions ne sont appelées QU'EN MODE 1. En mode 0, auth_guard garde `sso_role`
// et le rôle d'ident (groupes Authentik -> admin/editor/viewer sur l'unique tenant `default`), INCHANGÉ.
// ================================================================================================
















// ================================================================================================
// GESTION DES TENANTS EN ROUTES HTTP (#2c) — EXPOSE l'onboarding/suspension/destruction + les grants
// des mécanismes internes #2a-3 (tenant_provision/tenant_destroy/tenant_generate_key). Toutes GATÉES
// SERVEUR : (a) path-guard `tenant_mgmt_gate` dans auth_guard ; (b) re-check role/superadmin DANS chaque
// handler (défense en profondeur). Le CRUD de tenant (créer/suspendre/détruire) + les grants CROSS-tenant
// = SUPER-ADMIN uniquement ; un tenant-admin ne gère QUE les grants de SON tenant courant (jamais un autre,
// jamais s'auto-escalader en superadmin — le rôle est un enum FERMÉ admin/editor/viewer et le flag
// is_superadmin n'est JAMAIS accessible ici). Toute mutation est auditée (control_ledger + event tenant).
// INVARIANT ABSOLU : en mode 0 (multi_tenant=false), toutes ces routes sont INERTES (état vide/`default`
// ou 404) et n'ouvrent JAMAIS de control-plane -> comportement STRICTEMENT identique à aujourd'hui.
// ================================================================================================












// ---------- (#2c) HANDLERS HTTP ----------









// ================================================================================================
// CONVENTION MULTI-TENANT (#2a-1) — MT-KEY: par db_path.
// TOUT cache / registre / pool PROCESS-GLOBAL qui contient de la DONNÉE TENANT (ou des connexions
// ouvertes sur une base tenant) DOIT être CLÉ PAR `db_path`. En mono-tenant il n'existe qu'un seul
// db_path (= st.db_path) -> une seule entrée par map -> comportement STRICTEMENT identique (perf incluse).
// En multi-tenant (futur, PLUME_MULTI_TENANT=1) le routing per-tenant fournit le db_path courant.
// NE JAMAIS réintroduire un singleton `static …Cache/Pool/Set/Registry` NON clé au-dessus du handle DB :
// l'état vit AU-DESSUS du chiffrement SQLCipher, il fuiterait donc inter-tenant MALGRÉ la crypto par
// tenant. Les 5 points re-clés ici : READ_POOL, EVENTS_COUNT_CACHE,
// FRESHNESS_CACHE, PARSERS, QUERY_CANCEL.
// ================================================================================================









static INGEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);







/// Rétention + rollup (cron horaire) : borne la croissance de la base. Cf. plan données.
/// Dashboard « Vue d'ensemble (rapide) » — agrégations PRÉ-CALCULÉES depuis `event_rollup` (panneaux
/// SQL directs, is_soql=0, __FROM__ = fenêtre). Évite de scanner `event` à chaque fois (la requête
/// `severity>=3 by source` passait de ~1,9 s à quasi instantané). Idempotent par nom. Vue 'SOC', repliée.
///
/// `P10.28-l` — AVANT : présence lue par `.is_ok()` (une lecture RATÉE valait absence : un second tableau du même nom
/// était semé), puis en-tête, rattachement en `let _` et chaque panneau en `let _` : un panneau refusé laissait un
/// tableau PARTIEL que l'idempotence par nom tenait pour semé, jamais réparé. DÉSORMAIS : `seed_dashboard_head_named`
/// (le tout-ou-rien des semis par nom, `semer_sous_son_drapeau` avec le nom pour point de reprise) — une transaction,
/// chaque panneau propagé, `Ok(1)` exigé ; un refus annule le tableau entier, est dit et compté, et le démarrage suivant
/// le sème entier. Littéraux des panneaux inchangés.
fn seed_rollup_dashboard(conn: &Connection) {
    seed_dashboard_head_named(conn, "Vue d'ensemble (rapide)", "SOC", true, |conn, did| {
        // is_soql=0 -> SQL direct sur event_rollup (pré-agrégé) ; __FROM__/__TO__ remplacés par la fenêtre.
        // Les panneaux « par src_ip / par host » lisent désormais le PRÉ-AGRÉGÉ (v33) au lieu de scanner event.
        // Ces panneaux n'utilisent QUE les colonnes du rollup (pas de json_extract) -> robustes aux évolutions
        // du format `fields`. src_ip<>'' filtre le lump basse-sévérité (cf. borne v33). NB : SQL sur rollup =
        // is_soql=0, le compilateur soql guatx-core n'y touche pas (event_rollup n'est pas un objet GXQL).
        let panels: [(&str, &str, &str); 7] = [
            ("Volume dans le temps", "SELECT bucket, SUM(n) AS n FROM event_rollup WHERE bucket>=__FROM__ GROUP BY bucket ORDER BY bucket", "line"),
            ("Par source", "SELECT source, SUM(n) AS n FROM event_rollup WHERE bucket>=__FROM__ GROUP BY source ORDER BY n DESC LIMIT 20", "bar"),
            ("Sévérité >=3 par source", "SELECT source, SUM(n) AS n FROM event_rollup WHERE bucket>=__FROM__ AND severity>=3 GROUP BY source ORDER BY n DESC LIMIT 20", "bar"),
            ("Par action (CIM)", "SELECT action, SUM(n) AS n FROM event_rollup WHERE bucket>=__FROM__ AND action<>'' GROUP BY action ORDER BY n DESC LIMIT 20", "bar"),
            ("Par sévérité", "SELECT severity, SUM(n) AS n FROM event_rollup WHERE bucket>=__FROM__ GROUP BY severity ORDER BY severity", "bar"),
            ("Sévérité >=3 par src_ip", "SELECT src_ip, SUM(n) AS n FROM event_rollup WHERE bucket>=__FROM__ AND severity>=3 AND src_ip<>'' GROUP BY src_ip ORDER BY n DESC LIMIT 20", "bar"),
            ("Volume par host", "SELECT host, SUM(n) AS n FROM event_rollup WHERE bucket>=__FROM__ AND host<>'' GROUP BY host ORDER BY n DESC LIMIT 20", "bar"),
        ];
        for (i, (title, q, viz)) in panels.iter().enumerate() {
            let ecrites = conn.execute(
                "INSERT INTO panel(dashboard_id,title,query,is_soql,viz,position,cols) VALUES(?1,?2,?3,0,?4,?5,2)",
                params![did, title, q, viz, i as i64],
            )?;
            // `Ok(0)` (un `RAISE(IGNORE)`) n'a rien écrit : c'est un refus, le tableau entier est annulé.
            if ecrites != 1 {
                return Err(rusqlite::Error::StatementChangedRows(ecrites));
            }
        }
        Ok(())
    });
}











// Fabriques de réponses d'erreur JSON. Chacune émet EXACTEMENT
// `(StatusCode::X, Json(json!({"error": msg}))).into_response()` : statut + corps `{"error":"<msg>"}`
// BYTE-IDENTIQUES aux sites inline qu'elles remplacent (json! sérialise `String`/`&str` à l'identique).
// `err_json` est la base (statut variable) ; les 4 nommées figent le statut usuel.
/// UNE 500 LAISSE UNE TRACE QU'ON PEUT SUIVRE — des deux côtés.
///
/// CE QUI ÉTAIT CASSÉ (établi le 2026-08-02 par LECTURE et COMPTAGE, hors tests et hors
/// commentaires) : **234** chemins rendent un 5xx — **193** appels à `server_err(` et **41**
/// `INTERNAL_SERVER_ERROR` littéraux —, **aucun** TraceLayer / access-log n'est monté (déjà noté
/// dans `ingest/pubsub.rs`), et le mot `request_id` n'existe nulle part dans la couche HTTP. Le
/// client recevait `{"error":"erreur interne"}` et le serveur ne gardait **rien** : impossible de
/// relier le ticket d'un utilisateur à ce qui s'est passé sur la machine.
///
/// LA FORME DÉRIVÉE, ET SA PORTÉE EXACTE. On n'instrumente pas 234 sites : `err_json` est le point de
/// passage des erreurs JSON (`bad_req`/`forbidden`/`not_found`/`server_err` s'y réduisent), donc les
/// **197** chemins qui passent par lui — les 193 `server_err(` + 4 `err_json(INTERNAL_SERVER_ERROR…)`
/// — sont tracés d'un coup, y compris ceux qu'on ajoutera : la condition n'énumère aucun code, c'est
/// `code.is_server_error()`. Les 4xx (faute du client) gardent EXACTEMENT leur forme d'avant : aucun
/// champ ajouté, aucune ligne de journal.
///
/// CE QUE ÇA NE COUVRE PAS, COMPTÉ : **37** sites construisent leur 500 SANS passer par ici —
/// `(StatusCode::INTERNAL_SERVER_ERROR, "…").into_response()`, dont 10 dans `tenants.rs`, 7 dans
/// `handlers/admin_ui.rs`, 4 dans `handlers/notifiers.rs`, 4 dans `handlers/detection.rs`. Ils ne
/// rendent pas du JSON (corps texte nu) : les faire passer par `err_json` CHANGERAIT leur contrat de
/// réponse, ce qui n'est pas un correctif de traçabilité mais une modification d'API. Dette DÉCLARÉE
/// et comptée, pas un angle mort.
///
/// L'identifiant est court, greppable, et rendu au client : `plume-e<pid>-<n>`. Le journal du daemon
/// n'est PAS collecté par le collecteur `journal` (il ne suit que sshd/sudo/su) -> aucune boucle
/// d'auto-ingestion.
static ERR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// AVEU : sert `{error, id}` (5xx) ou `{error}` ; le corps est posé par `err_json_et_identifiant`.
fn err_json(code: StatusCode, msg: impl Into<String>) -> Response {
    err_json_et_identifiant(code, msg).1
}
/// `P10.29-l` — UN identifiant de corrélation `plume-e<pid>-<n>`, tiré de la MÊME séquence que celui de `err_json` :
/// un site qui sert un 5xx sous un corps de forme propre (refus de purge `{ok, refusal, message}`) le rend au client
/// et le pose sur sa ligne de journal, sans dupliquer le format ni ouvrir une seconde séquence.
fn identifiant_de_correlation() -> String {
    let n = ERR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("plume-e{}-{n}", std::process::id())
}
/// `P10.29-l` — `err_json` qui rend AUSSI l'identifiant de corrélation servi (`Some` pour un 5xx, `None` sinon), pour
/// qu'un site qui journalise une cause à part puisse la relier au ticket du client. Corps et trace inchangés.
fn err_json_et_identifiant(code: StatusCode, msg: impl Into<String>) -> (Option<String>, Response) {
    let msg = msg.into();
    if code.is_server_error() {
        let id = identifiant_de_correlation();
        // La SEULE trace serveur d'un 5xx. `eprintln!` (stderr -> journald/conteneur), comme le reste
        // du diagnostic du daemon : aucune dépendance de journalisation ajoutée.
        eprintln!("[{id}] HTTP {} : {msg}", code.as_u16());
        return (Some(id.clone()), (code, Json(json!({ "error": msg, "id": id }))).into_response());
    }
    (None, (code, Json(json!({ "error": msg }))).into_response())
}
/// #59 — valeur d'un flag CLI `--k <v>` dans argv (None si absent/sans valeur). Helper des sous-commandes.
fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}
fn bad_req(msg: impl Into<String>) -> Response { err_json(StatusCode::BAD_REQUEST, msg) }
fn forbidden(msg: impl Into<String>) -> Response { err_json(StatusCode::FORBIDDEN, msg) }
fn not_found(msg: impl Into<String>) -> Response { err_json(StatusCode::NOT_FOUND, msg) }
fn server_err(msg: impl Into<String>) -> Response { err_json(StatusCode::INTERNAL_SERVER_ERROR, msg) }

// Accès ergonomique aux champs d'un corps JSON. Chaque méthode reproduit EXACTEMENT
// le motif inline `b.get(k).and_then(|v| v.as_T()).unwrap_or(def)` qu'elle remplace : mêmes défauts, mêmes
// types de retour, substitution mécanique byte-identique prouvée par la suite de tests. `str_field` fige
// le défaut `""` (seule variante inline courante) ; `i64_field`/`bool_field` gardent le défaut par site.
trait JsonBody {
    fn str_field(&self, k: &str) -> &str;
    fn trimmed(&self, k: &str) -> String;
    fn i64_field(&self, k: &str, def: i64) -> i64;
    fn bool_field(&self, k: &str, def: bool) -> bool;
}
impl JsonBody for serde_json::Value {
    fn str_field(&self, k: &str) -> &str { self.get(k).and_then(|v| v.as_str()).unwrap_or("") }
    fn trimmed(&self, k: &str) -> String { self.str_field(k).trim().to_string() }
    fn i64_field(&self, k: &str, def: i64) -> i64 { self.get(k).and_then(|v| v.as_i64()).unwrap_or(def) }
    fn bool_field(&self, k: &str, def: bool) -> bool { self.get(k).and_then(|v| v.as_bool()).unwrap_or(def) }
}


/// LA VALEUR QUE PREND « AUCUN ARGUMENT » dans le dispatch de la ligne de commande : le serveur. Un
/// sentinelle que la ligne de commande ne peut pas produire (un argument vide est une chaîne vide, pas
/// un argument absent, et il est refusé comme inconnu), pour que l'absence soit une valeur lue et non une
/// branche muette (`P4.1-r`).
const ARGUMENT_ABSENT_LE_SERVEUR: &str = "\u{0}serveur";

/// Sous-commandes qui n'existent QUE dans certains builds. Le dispatch de `cold-backup-plan` est
/// `#[cfg(feature = "cold_tier")]` : sans la feature, la branche N'EXISTE PAS. L'aide doit le dire
/// (« indisponible » plutôt que de la promettre), et le rejet doit le dire aussi — sinon un
/// opérateur qui suit la doc du tier froid lit « argument inconnu » et croit à une faute de frappe.
#[cfg(feature = "cold_tier")]
const SUBCOMMANDS_COLD: [(&str, &str); 3] = [
    ("cold-backup-plan", "cold-backup-plan — plan de sauvegarde du tier froid (n'écrit rien ; prend brièvement le verrou d'écriture s'il voit un fichier froid sans ligne cold_seal)"),
    ("cold-escrow", "cold-escrow <destination> — met à l'abri les jours froids scellés sous <destination>/cold (copie verbatim incrémentale, jamais de suppression ; ce que le planificateur natif fait après chaque cycle)"),
    ("cold-aging-plan", "cold-aging-plan — plan d'exécution + chronométrage de la passe de vieillissement (lecture seule)"),
];
#[cfg(not(feature = "cold_tier"))]
const SUBCOMMANDS_COLD: [(&str, &str); 3] = [
    ("cold-backup-plan", "cold-backup-plan — INDISPONIBLE dans ce binaire (compilé sans `--features cold_tier`)"),
    ("cold-escrow", "cold-escrow — INDISPONIBLE dans ce binaire (compilé sans `--features cold_tier`)"),
    ("cold-aging-plan", "cold-aging-plan — INDISPONIBLE dans ce binaire (compilé sans `--features cold_tier`)"),
];

/// LES SOUS-COMMANDES DU DAEMON, avec leur ligne d'aide. Sert UNIQUEMENT à l'affichage : la
/// détection d'une sous-commande INCONNUE, elle, n'est PAS une comparaison à cette liste (cf. la
/// garde en bas de `main`). La liste est tenue alignée sur le code par
/// `aide_cli_liste_les_memes_sous_commandes_que_le_dispatch` (elle lit `main.rs`).
const SUBCOMMANDS: [(&str, &str); 26] = [
    ("hashpw", "hashpw [<mdp>] — hash argon2 d'un mot de passe (stdin si omis)"),
    ("secret-des-gestes", "secret-des-gestes [--generer] — empreinte argon2id du secret des gestes (secret lu sur stdin, ou engendré et affiché une fois sur stderr) pour PLUME_GESTURE_SECRET_FILE"),
    ("respond", "respond — boucle du moteur de réponse (service séparé)"),
    ("verify", "verify — vérifie la chaîne d'intégrité du ledger"),
    ("verify-control", "verify-control [--export <f> [--prev <hash>]] — vérifie la chaîne d'intégrité du journal du PLAN DE CONTRÔLE (accès superadmin, ouvertures d'urgence) et son ancre (points de contrôle signés, clé publique épinglée PLUME_LEDGER_PUBKEY), dans la base ou dans une copie exportée ; 0 = intègre et ancrée, ou journal vierge, 1 = rupture ou réécriture nommée, 2 = AUCUN verdict"),
    ("ledger-export", "ledger-export [--from <id>] [--out <f>] — export JSONL du ledger"),
    ("ledger-verify-export", "ledger-verify-export <f> — vérifie un export hors-ligne (une tranche répétée à l'identique est écartée et dite, une fourche accusée)"),
    ("scim-token", "scim-token — génère/affiche le jeton SCIM"),
    ("token", "token <sous-commande> — jetons d'agent"),
    ("sigma-import", "sigma-import <chemin> — importe des règles Sigma"),
    ("retention", "retention — applique la rétention maintenant"),
    ("purge", "purge — purge ciblée (cf. docs/PURGE.md)"),
    ("backup", "backup [--out <f>] — sauvegarde chiffrée"),
    ("restore", "restore <f> [<base>] [--force] [--allow-unsigned] [--allow-revoked-signer=<empreinte>] — restaure une sauvegarde ; la signature de l'émetteur est vérifiée contre PLUME_BACKUP_TRUSTED_SIGNERS avant toute publication, une archive au destinataire non signée n'est admise qu'avec --allow-unsigned, une archive signée par une clé de PLUME_BACKUP_REVOKED_SIGNERS qu'avec --allow-revoked-signer=<son empreinte>"),
    ("backup-verify", "backup-verify <f> — vérifie une sauvegarde (structure ; restauration complète si la clé de lecture est fournie, signature de l'émetteur comprise)"),
    ("backup-signing-keygen", "backup-signing-keygen --out <fichier> — engendre la paire de signature des archives : clé PRIVÉE écrite dans <fichier> (créé en 0600, un fichier existant est refusé), clé PUBLIQUE seule affichée"),
    ("restore-drill", "restore-drill <status|record> — exercice de restauration : depuis quand aucun n'a eu lieu, ou enregistre une attestation"),
    ("chiffrer-au-repos", "chiffrer-au-repos — chiffre une base EXISTANTE restée en clair. IRRÉVERSIBLE : exige une clé explicite, PLUME_DB_KEY_ESCROWED=1, et produit une sauvegarde VÉRIFIÉE PAR RESTAURATION avant de basculer"),
    ("backup-prune-plan", "backup-prune-plan — plan de purge des sauvegardes (lecture seule)"),
    ("backup-classify", "backup-classify <nom>… — classe de rétention d'un nom de sauvegarde, une ligne « <nom> <classe> » par nom (stdin si aucun argument ; sortie 3 si un nom est inclassable, donc jamais purgé)"),
    ("migrate-check", "migrate-check — compare le schéma live au code (lecture seule)"),
    ("db-stats", "db-stats — occupation disque SQLite (lecture seule)"),
    ("integrity-check", "integrity-check [--full] [<chemin>] — contrôle d'intégrité SQLite en lecture seule (quick_check, integrity_check avec --full, plus cipher_integrity_check sous clé), une ligne JSON sur stdout ; 0 = sain, 1 = corrompu, 2 = AUCUN verdict (absente ou vide, clé fausse ou en-tête illisible, base occupée), 78 = PLUME_DB_KEY_FILE posé mais illisible (fail-closed, avant tout examen) ; applique la clé du démon même sur un chemin donné : une copie déchiffrée s'examine sans aucune clé du démon (ni PLUME_DB_KEY ni PLUME_DB_KEY_FILE, dans l'environnement comme dans le fichier PLUME_CONFIG — soc.conf sur un hôte systemd —, ni fichier de clé auto-engendrée PLUME_DB_KEY_AUTO_PATH, défaut <PLUME_DB>.key) ; un argument inconnu (drapeau ou second chemin) sort en 2 sans rien juger ; ne crée ni ne délie -wal ni -shm, sauf si le démon s'arrête pendant l'examen (course entre le stat et l'ouverture)"),
    ("reindex", "reindex [--dry-run] [--accepter-les-ecritures-refusees] [<chemin>] — répare des index désaccordés de leur table : juge d'abord par le contrôle complet d'integrity-check, n'écrit que si TOUTES ses lignes sont « wrong # of entries in index X » ou « row N missing from index X », relit chaque nom dans sqlite_master, un REINDEX par transaction (attente du verrou bornée), rejuge après ; une ligne JSON sur stdout ; 0 = saine ou réparée, 1 = non réparée (avec --dry-run : à réindexer, rien d'écrit), 2 = refus, rien d'écrit (contrôle sans verdict, défaut d'une autre classe, plafond de lignes atteint, nom absent du schéma, argument inconnu), 78 = PLUME_DB_KEY_FILE posé mais illisible (fail-closed, avant tout examen, sans ligne JSON) ; sans --accepter-les-ecritures-refusees aucune écriture : à côté du démon vivant, ses écritures attendent 5 s puis sont refusées et une alerte de règle peut se perdre ; ouvre en écriture SANS créer le fichier et sans contrat de schéma, avec la clé du démon ; sur une base WAL fermée proprement, l'ouverture en écriture CRÉE -wal et -shm (à root sous sudo), retirés à la fermeture"),
    ("fts-compact", "fts-compact — fusionne les segments de l'index plein-texte (rend les octets morts des purges)"),
    ("spool-requeue", "spool-requeue [--dry-run] — remet dans la file d'ingest les lots mis en QUARANTAINE (écartés après un ROLLBACK, donc rejouables et absents de la base). N'ouvre PAS la base : le geste reste disponible quand le démon refuse de servir"),
];

fn usage() -> String {
    let mut s = String::from(
        "plume-daemon — SOC/XDR souverain.\n\n\
         Usage :\n  \
         plume-daemon                    lance le serveur (aucun argument)\n  \
         plume-daemon <sous-commande>    outil ponctuel, puis sortie\n  \
         plume-daemon --version          version + version de schéma attendue\n\n\
         Sous-commandes :\n",
    );
    for (_, aide) in SUBCOMMANDS.iter().chain(SUBCOMMANDS_COLD.iter()) {
        s.push_str(&format!("  {aide}\n"));
    }
    s.push_str(
        "\nConfiguration : variables PLUME_* (cf. README.md). `<sous-commande> --help` quand elle\n\
         en propose une (p. ex. migrate-check).\n",
    );
    s
}

/// `P4.1-v` — REMET EN FILE LES LOTS ÉCARTÉS, ET NE REND JAMAIS LA MAIN.
///
/// AUCUNE OUVERTURE DE BASE ICI, ET C'EST LOAD-BEARING : ce geste sert précisément quand la porte
/// refuse de servir, c'est-à-dire au moment où la quarantaine se remplit le plus vite. Lui opposer le
/// contrat de schéma le retirerait des mains de l'exploitant à l'instant où il compte.
///
/// TROIS SORTIES DISTINCTES, parce qu'elles n'appellent pas la même suite : 0 = fait (ou rien à
/// faire), 1 = fait PARTIELLEMENT (des lots sont restés, et ils sont nommés), 2 = la quarantaine n'a
/// pas pu être ÉNUMÉRÉE, donc rien n'a été tenté et le compte reste inconnu.
/// LE CHEMIN ARRIVE RÉSOLU, il ne se lit pas ici. Cette fonction ÉNUMÈRE un répertoire, donc elle
/// répond de tout ce qu'elle abandonne — et lui faire lire la configuration au passage y ferait
/// entrer la lecture de configuration ELLE-MÊME, une fonction partagée par toutes les
/// sous-commandes, que ce lot n'a aucune raison de remanier (mesuré : deux branches d'abandon
/// préexistantes accusées du seul fait de cet appel).
fn commande_spool_requeue(spool: &str, a_blanc: bool) -> ! {
    let bilan = match crate::state::remettre_la_quarantaine_en_file(spool, a_blanc) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("spool-requeue : {e} — AUCUN lot remis en file.");
            std::process::exit(2);
        }
    };
    if bilan.trouves.is_empty() {
        println!("spool-requeue : quarantaine VIDE — rien à remettre en file.");
        std::process::exit(0);
    }
    if a_blanc {
        println!("spool-requeue --dry-run : {} lot(s) SERAIENT remis en file.", bilan.trouves.len());
        for n in bilan.trouves.iter().take(10) {
            println!("  {n}");
        }
        if bilan.trouves.len() > 10 {
            println!("  … et {} autre(s)", bilan.trouves.len() - 10);
        }
        std::process::exit(0);
    }
    println!(
        "spool-requeue : {} lot(s) remis dans la file d'ingest ({spool}). Le démon les reprend à sa \
         cadence ; la profondeur de quarantaine servie par la surface de santé doit retomber.",
        bilan.remis
    );
    if !bilan.refuses.is_empty() {
        eprintln!("spool-requeue : {} lot(s) NON remis, restés en quarantaine :", bilan.refuses.len());
        for r in bilan.refuses.iter().take(10) {
            eprintln!("  {r}");
        }
        std::process::exit(1);
    }
    std::process::exit(0);
}

/// `ledger-verify-export <fichier> [--prev <hash>]` — VÉRIFIE HORS LIGNE UNE COPIE DU REGISTRE, ET NE REND JAMAIS LA
/// MAIN. Recalcule la chaîne de hachage sur le JSONL, indépendamment de la base. `--prev` = hachage attendu avant la
/// première ligne (export incrémental) ; défaut "" (origine, export complet). `P10.27-k` : une ligne répétée À
/// L'IDENTIQUE (envoi dont le curseur n'a pas été validé, export relancé sur le même fichier) est écartée et DITE, une
/// fourche reste accusée.
///
/// TROIS SORTIES, et c'est le code qu'un script d'exploitation lit : 0 = copie intègre, 1 = rupture nommée (« EXPORT
/// COMPROMIS »), 2 = rien n'a été vérifié (usage, fichier illisible). La sortie est prise ICI, et pas dans `main`, pour
/// qu'un témoin la mesure sur un vrai processus (ré-exécution du binaire de test) : une accusation imprimée qui sortirait
/// en 0 serait lue comme un verdict vert.
fn commande_ledger_verify_export(args: &[String]) -> ! {
    let path = match args.iter().skip(2).find(|a| !a.starts_with('-')) {
        Some(p) => p.clone(),
        None => {
            eprintln!("usage : plume-daemon ledger-verify-export <fichier> [--prev <hash>]");
            std::process::exit(2);
        }
    };
    let prev = flag_val(args, "--prev").unwrap_or_default();
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ledger-verify-export: lecture {path}: {e}");
            std::process::exit(2);
        }
    };
    let lines: Vec<String> = content.lines().filter(|l| !l.trim().is_empty()).map(String::from).collect();
    let (code, phrase) = crate::governance::verdict_hors_ligne_de_la_copie_du_registre(&lines, &prev);
    println!("{phrase}");
    std::process::exit(code);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // LE RÉPERTOIRE DE DÉVERSEMENT, POSÉ AVANT TOUT. `sqlite3_os_init()` lit `getenv("SQLITE_TMPDIR")`
    // UNE SEULE FOIS, à la première initialisation de SQLite : le poser plus tard n'aurait AUCUN effet.
    // Ici, avant tout branchement de sous-commande — un appel par sous-commande serait une ÉNUMÉRATION.
    // SILENCIEUX : c'est `server::run` qui RAPPORTE (il sait qu'il est le daemon) ; `hashpw`/`--help`,
    // qui n'ouvrent aucune base, n'ont pas à imprimer un avertissement de plafond.
    // AU DÉFAUT, CET APPEL NE FAIT RIEN : pas de déversement demandé -> pas de répertoire créé, pas de
    // `SQLITE_TMPDIR` posé. Un `sqltmp` présent sur le volume laisserait croire que des tris y passent.
    let _ = sqlite_plafond::deversement_init(&cfg(&load_config(), "PLUME_DB", "/var/lib/plume/db/plume.db"));
    // S26 — CE QUE LE MOTEUR FAIT D'UN TRI EST LU, PAS SUPPOSÉ, ET LE REFUS EST ICI.
    // SQLCipher chiffre les pages de la base, PAS les fichiers temporaires de SQLite : un tri qui
    // déverse écrit des VALEURS D'ÉVÉNEMENT EN CLAIR. Toute la garantie tient donc à ce qu'une connexion
    // qui ne pose aucun réglage trie EN MÉMOIRE — propriété de la LIAISON SQLite, pas de ce dépôt, et
    // qui n'était jusqu'ici qu'affirmée en commentaire. Elle est désormais INTERROGÉE sur une connexion
    // nue, et un désaccord ARRÊTE le processus : un avertissement ne servirait à rien, quand on le
    // lirait la fuite serait déjà écrite.
    // AU MÊME ENDROIT QUE `deversement_init`, ET POUR LA MÊME RAISON : la propriété mesurée est celle du
    // PROCESSUS (valeur compilée du moteur + mot d'exploitation), pas celle d'une sous-commande — une
    // garde par sous-commande serait une ÉNUMÉRATION, et c'est ce genre de liste qui a déjà lâché ici.
    if let Err(refus) = sqlite_plafond::garde_du_tri_en_memoire() {
        eprintln!("[plafond] {refus}");
        std::process::exit(1);
    }
    if args.get(1).map(String::as_str) == Some("hashpw") {
        let pw = match args.get(2) {
            Some(p) => p.clone(),
            None => {
                use std::io::Read;
                let mut s = String::new();
                let _ = std::io::stdin().read_to_string(&mut s);
                s.trim().to_string()
            }
        };
        use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
        let salt = SaltString::generate(&mut OsRng);
        match argon2::Argon2::default().hash_password(pw.as_bytes(), &salt) {
            Ok(h) => println!("{h}"),
            Err(e) => {
                eprintln!("erreur hash: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    // `P10.24-m` — l'empreinte du secret des gestes (voir `secret_des_gestes::sous_commande_secret_des_gestes`).
    if args.get(1).map(String::as_str) == Some("secret-des-gestes") {
        std::process::exit(secret_des_gestes::sous_commande_secret_des_gestes(&args));
    }
    if args.get(1).map(String::as_str) == Some("respond") {
        respond_run();
        return;
    }
    if args.get(1).map(String::as_str) == Some("verify") {
        verify_run();
        return;
    }
    // `P10.7-r` (suite, décision de l'exploitant du 2026-11-03) — `verify-control` JUGE LA MÊME ANCRE QUE `verify`
    // AVANT DE CONCLURE : une épingle posée mais illisible y valait « aucune clé publique n'est épinglée » (phrase
    // fausse), et une entrée de clé antérieure refusée y passait inaperçue. Refus NOMMÉ, sortie 2, aucun verdict.
    // Ce bloc précède le bras au lieu d'y entrer parce que le bras est épinglé à l'octet par son témoin de texte
    // (`jcah_le_bras_de_main_delegue`). Les clés antérieures, elles, ne sont pas honorées par `verify-control` :
    // leurs empreintes lient les checkpoints du REGISTRE, jamais les points du journal de contrôle, et
    // `rbac::commande_verify_control` ne reçoit qu'une clé.
    if args.get(1).is_some_and(|a| a == "verify-control") {
        if let Err(refus) = crate::ledger::ancre_epinglee(&load_config()) {
            println!("VERDICT IMPOSSIBLE : {refus} — aucun verdict d'ancrage n'est rendu");
            std::process::exit(2);
        }
    }

    // `P10.7-p` — ARMEMENT DU VÉRIFICATEUR DU PLAN DE CONTRÔLE. Sans ces lignes, `control_ledger_verify_conn`
    // était un REMÈDE NON ARMÉ : un instrument correct, prouvé par mutation, que personne ne pouvait jouer.
    // C'est exactement le défaut qu'une garde de ce dépôt poursuit, et le laisser dans un instrument
    // d'INTÉGRITÉ aurait été le pire endroit possible.
    //
    // TROIS SORTIES, ET LA TROISIÈME EST CE QUI DISTINGUE CE VERDICT D'UNE OPINION : `0` = chaîne LUE
    // ENTIÈREMENT et intègre · `1` = rupture NOMMÉE · `2` = REFUS DE CONCLURE, jamais un vert silencieux.
    // Ce dernier existe parce que le vérificateur du journal voisin, lui, RETIRE silencieusement du scan
    // toute ligne illisible et rend « aucune rupture » sur une chaîne amputée — mesuré le 2026-08-31.
    // Celui-ci ne le fait pas : une ligne illisible lui fait rendre une erreur, et l'exploitant l'apprend.
    //
    // `P10.7-r` — ET L'ANCRE. Une chaîne intègre n'est plus un « OK » à elle seule : supprimer des maillons puis
    // re-chaîner le reste la laissait intègre. Le verdict (`verdict_de_verify_control`) juge ensuite les points de
    // contrôle signés contre la clé publique ÉPINGLÉE ; sans épingle, ou tête non couverte, il le DIT et sort en 2.
    // `--export <f>` juge de même une copie téléchargée, hors ligne, sans la base.
    if args.get(1).map(String::as_str) == Some("verify-control") {
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        let chemin = crate::state::control_db_path(&conf, &db_path);
        let (code, phrase) = crate::rbac::commande_verify_control(&args, &chemin, crate::state::control_key().as_deref(), crate::ledger::ledger_pinned_pubkey().as_ref());
        println!("{phrase}");
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    // #59 — EXPORT du ledger (chaîne préservée) : `plume-daemon ledger-export [--from <id>] [--out <file>]`.
    // JSONL id,ts,kind,detail,prev_hash,hash à partir de --from (exclu ; défaut 0 = complet). READ-ONLY
    // (SELECT seul sur `ledger` -> aucune mutation). --out écrit un fichier (append-only WORM-friendly),
    // sinon stdout. La copie est vérifiable hors-ligne (ledger-verify-export).
    if args.get(1).map(String::as_str) == Some("ledger-export") {
        let from: i64 = flag_val(&args, "--from").and_then(|s| s.parse().ok()).unwrap_or(0).max(0);
        let out = flag_val(&args, "--out");
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        // SANS CONTRAT, assumé : l'export du ledger est un outil de DIAGNOSTIC (SELECT seul) et la
        // base qu'on veut exporter est souvent justement celle qui a un problème. Le refuser sur une
        // base abîmée retirerait la preuve au moment où elle sert.
        let conn = match open_db_without_schema_contract(&db_path) {
            Ok(c) => c,
            Err(e) => { eprintln!("ledger-export: ouverture {db_path}: {e}"); std::process::exit(2); }
        };
        // `P10.7-s` — LE REFUS SORT SUR LE CODE `2`, comme les deux vérificateurs voisins (`verify` /
        // `verify-control`) : « je n'ai pas pu lire » n'est ni un export réussi (`0`) ni une copie
        // compromise (`1`). Et il part sur STDERR, à l'inverse de `verify_run` qui parle sur stdout — la
        // différence n'est pas un oubli : ici stdout EST le canal de la copie quand `--out` est absent
        // (`plume-daemon ledger-export > copie.jsonl`), donc y écrire un message le ferait ENTRER dans la
        // copie. Les lignes de succès de cette sous-commande étaient déjà sur stderr pour cette raison.
        let (lines, last_id, last_hash) = match ledger_export_lines(&conn, from, 0) {
            Ok(t) => t,
            Err(e) => { eprintln!("EXPORT IMPOSSIBLE : {e} — aucune copie n'est produite sur une chaîne partiellement lue"); std::process::exit(2); }
        };
        match &out {
            Some(path) => {
                // CLI opérateur (shell de confiance) -> confine_root=None : chemin d'export LIBRE (inchangé).
                if let Err(e) = ledger_sink_write("file", path, &lines, None) { eprintln!("ledger-export: {e}"); std::process::exit(2); }
                eprintln!("ledger-export : {} entrées -> {path} (last_id={last_id}, last_hash={last_hash})", lines.len());
            }
            None => {
                let _ = ledger_sink_write("stdout", "", &lines, None);
                eprintln!("ledger-export : {} entrées (last_id={last_id}, last_hash={last_hash})", lines.len());
            }
        }
        return;
    }
    // #59 — VÉRIFICATION EXTERNE d'une copie exportée : `plume-daemon ledger-verify-export <fichier>
    // [--prev <hash>]` (ne rend jamais la main : `commande_ledger_verify_export`).
    if args.get(1).map(String::as_str) == Some("ledger-verify-export") {
        commande_ledger_verify_export(&args);
    }
    // #59 — jeton SCIM : `plume-daemon scim-token <tenant> [description]`. Crée un bearer de provisioning
    // (stocké HASHÉ sha256 dans le control-plane), scopé au tenant. Affiché UNE fois. Mode 1 (control-plane).
    if args.get(1).map(String::as_str) == Some("scim-token") {
        let tenant = match args.get(2) {
            Some(t) => t.clone(),
            None => { eprintln!("usage : plume-daemon scim-token <tenant> [description]"); std::process::exit(2); }
        };
        let desc = args.get(3).cloned().unwrap_or_default();
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        let cp = match init_control_plane(&conf, &db_path) {
            Ok(cp) => cp,
            Err(e) => { eprintln!("scim-token: control-plane indisponible: {e}"); std::process::exit(2); }
        };
        let mut b = [0u8; 32];
        {
            use std::io::Read;
            std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("urandom");
        }
        let token = hex_encode(&b);
        // `P10.34-h` — UN JETON NE NAÎT QUE POUR UN TENANT AU CATALOGUE. Frappé sous un identifiant absent, il était annoncé
        // « créé » alors que l'authentification le refuse (jointure avec `tenant`) et que la création d'un tenant sous cet
        // identifiant l'efface : l'insertion est conditionnée, dans le même énoncé, à la présence du tenant ; sinon rien
        // n'est inscrit, aucun jeton n'est affiché, et la sortie est non nulle.
        let inscrits = {
            let conn = cp.conn.lock();
            conn.execute(
                "INSERT INTO scim_token(hash,tenant_id,description,created) SELECT ?1,?2,?3,?4 WHERE EXISTS(SELECT 1 FROM tenant WHERE id=?2)",
                params![sha256_hex(token.as_bytes()), tenant, desc, now()],
            )
            .expect("insert scim_token")
        };
        if inscrits == 0 {
            eprintln!("scim-token : REFUS — le tenant '{tenant}' n'est pas au catalogue du plan de contrôle : aucun jeton n'est créé.");
            std::process::exit(2);
        }
        println!("{token}");
        eprintln!("jeton SCIM pour le tenant '{tenant}' créé (Authorization: Bearer <token>) — affiché une seule fois.");
        return;
    }
    if args.get(1).map(String::as_str) == Some("token") {
        // crée un token d'agent : `plume-daemon token <name> <hôte>` (machine) OU `<name> --relais`
        // (forwarder multi-hôtes). Affiche le secret UNE fois (SHA-256 stocké). P5.2-b : la PORTÉE est
        // désormais DÉCLARÉE — la forme à deux arguments produisait un jeton non lié, avec lequel une
        // enveloppe `{"host":"CONTROLEUR-DE-DOMAINE-USURPE"}` était acceptée et stockée sous ce nom (mesuré
        // le 2026-08-02). Le liage est aussi ce qui autorise le responder à agir sur cet hôte.
        let name = args.get(2).cloned().unwrap_or_else(|| "agent".into());
        let relais = args.iter().skip(3).any(|a| a == "--relais");
        let portee = match PorteeJeton::declarer(args.get(3).filter(|a| !a.starts_with("--")).map(String::as_str), relais) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("usage : plume-daemon token <nom> <hôte> | plume-daemon token <nom> --relais\n{e}");
                std::process::exit(2);
            }
        };
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        let mut b = [0u8; 32];
        {
            use std::io::Read;
            std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("urandom");
        }
        let token = hex_encode(&b);
        // Schéma qui n'est pas celui attendu -> on n'écrit pas de token dans une base à moitié migrée
        // (code 1 : la CLI est scriptée, un échec doit être détectable par `$?`). La PORTE le fait —
        // et depuis qu'elle le fait, une base PLUS RÉCENTE que ce binaire est refusée ici aussi.
        // `P10.33-g` — sur une base absente, la porte la CRÉERAIT sans la clé du démon : en clair.
        if let Err(e) = refuser_une_base_absente(&db_path, "token") {
            eprintln!("{e} — token NON créé. Arrêt propre.");
            std::process::exit(1);
        }
        let conn = match PreparedDb::open(&db_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[schema] {e} — token NON créé. Arrêt propre.");
                std::process::exit(1);
            }
        };
        inserer_jeton(&conn, &name, &sha256_hex(token.as_bytes()), None, None, &portee).expect("insert token");
        println!("{token}");
        match portee.hote_lie() {
            Some(h) => eprintln!("token agent '{name}' lié à l'hôte '{h}' créé — PLUME_TOKEN=... (responder autorisé sur cet hôte). Affiché une seule fois."),
            None => eprintln!("token RELAIS '{name}' créé — PLUME_TOKEN=... L'hôte des lignes reste celui que l'ÉMETTEUR déclare : il n'est PAS attesté, et quiconque tient ce jeton peut écrire sous n'importe quel nom d'hôte. Réservé aux forwarders multi-hôtes ; pour une machine, relancez avec son hôte. Affiché une seule fois."),
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("sigma-import") {
        // `plume-daemon sigma-import <fichier|dossier> [--dry-run]` — traduit des règles Sigma (YAML/JSON)
        // en règles Plume (GXQL) et les UPSERT en base (managed=2), OU affiche seulement le plan (--dry-run).
        // Émet un rapport JSON (importées / ignorées-avec-raison / résumé) sur stdout. GitOps -> préférer
        // config.d/sigma/ (managed=1) ; ce sous-commande sert l'import opérateur ponctuel / le pré-vol.
        let dry = args.iter().skip(2).any(|a| a == "--dry-run" || a == "-n");
        let path = match args.iter().skip(2).find(|a| !a.starts_with('-')) {
            Some(p) => p.clone(),
            None => { eprintln!("usage : plume-daemon sigma-import <fichier|dossier> [--dry-run]"); std::process::exit(2); }
        };
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        let p = std::path::Path::new(&path);
        let files: Vec<std::path::PathBuf> = if p.is_dir() {
            // Un dossier qu'on ne sait pas lister n'est pas un dossier vide : la commande le dit et sort 2,
            // au lieu d'un rapport « 0 importée » qui se lirait comme un dossier sans règle (`P4.1-r`).
            match sigma_overlay_files(p) {
                mesure_environnement::Mesure::Lue(v) => v,
                mesure_environnement::Mesure::Illisible { cause, detail } => {
                    eprintln!("sigma-import : dossier illisible ({cause}) : {detail}");
                    std::process::exit(2);
                }
            }
        } else if p.is_file() {
            vec![p.to_path_buf()]
        } else {
            eprintln!("sigma-import : chemin introuvable : {path}"); std::process::exit(2);
        };
        let mut docs: Vec<(String, Value)> = Vec::new();
        for f in &files {
            match std::fs::read_to_string(f) {
                Ok(txt) => match sigma_yaml_to_docs(&txt) {
                    Ok(ds) => { for d in ds { docs.push((f.display().to_string(), d)); } }
                    Err(e) => eprintln!("[sigma] {} : parse : {e} — ignoré", f.display()),
                },
                Err(e) => eprintln!("[sigma] {} : lecture : {e} — ignoré", f.display()),
            }
        }
        // MÊME contrat de schéma que `token`, et par la MÊME porte (le booléen de `migrate` était JETÉ
        // ici : on UPSERTait des règles de détection dans une base dont on savait le schéma incomplet).
        // `--dry-run` n'ouvre aucune base -> rien à préparer, l'import est purement calculatoire.
        let conn = if dry {
            None
        } else {
            if let Err(e) = refuser_une_base_absente(&db_path, "sigma-import") {
                eprintln!("{e} — AUCUNE règle importée. Arrêt propre.");
                std::process::exit(1);
            }
            match PreparedDb::open(&db_path) {
                Ok(c) => Some(c),
                Err(e) => {
                    eprintln!("[schema] {e} — AUCUNE règle importée. Arrêt propre.");
                    std::process::exit(1);
                }
            }
        };
        // Traduction, résolution, protection et écriture : `sigma_cli_importer` (sigma.rs). `P10.20-b` : une lecture
        // ratée ou une écriture refusée rend l'ARRÊT — sa ligne sur stderr, sortie en 1, sans paniquer.
        let SigmaCliRapport { imported, skipped } = match sigma_cli_importer(conn.as_deref(), &docs) {
            Ok(rapport) => rapport,
            Err(arret) => {
                eprintln!("{}", arret.ligne());
                std::process::exit(1);
            }
        };
        let report = json!({
            "dry_run": dry,
            "imported": imported,
            "skipped": skipped,
            "summary": { "imported": imported.len(), "skipped": skipped.len(), "files": files.len() }
        });
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }
    if args.get(1).map(String::as_str) == Some("retention") {
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        // La rétention SUPPRIME des lignes : elle passe par la porte comme tout le reste. Mesuré AVANT
        // ce correctif, avec le vrai binaire : sur une base estampillée 111 amputée de `net_ban` (celle
        // que le daemon refuse de servir) `retention` sortait en 0 et annonçait « rétention OK ».
        if let Err(e) = refuser_une_base_absente(&db_path, "retention") {
            eprintln!("{e} — AUCUNE rétention appliquée. Arrêt propre.");
            std::process::exit(1);
        }
        let conn = match PreparedDb::open(&db_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[schema] {e} — AUCUNE rétention appliquée. Arrêt propre.");
                std::process::exit(1);
            }
        };
        let db = Arc::new(Mutex::new(conn.into_connection()));
        retention_run(&db);
        println!("rétention OK");
        return;
    }
    // P10.7-b — COMPACTION DE L'INDEX PLEIN-TEXTE, À LA DEMANDE.
    //
    // POURQUOI UNE SOUS-COMMANDE À ELLE, alors que `retention` compacte déjà. Parce que `retention`
    // DÉTRUIT : un exploitant qui veut seulement rendre les octets morts d'un index gonflé n'a pas à
    // passer par une purge pour l'obtenir. Celle-ci n'efface RIEN — elle ne fait que fusionner des
    // segments (aucune ligne de `event` n'est touchée, aucun résultat de recherche ne change : vérifié
    // par mutation, `MATCH` rend le MÊME compte avant et après).
    //
    // LE DÉFAUT DE PASSES N'EST PAS LE MÊME QUE CELUI DU TICK, ET C'EST DÉLIBÉRÉ. La boucle horaire
    // veut être discrète (8 passes, ~7 s de verrou cumulé) ; un opérateur qui lance la commande veut
    // que ce soit FAIT. On ne pose donc qu'un DÉFAUT différent, par la MÊME clé et le MÊME résolveur :
    // `entry().or_insert` ne réécrit rien si `/etc/plume/soc.conf` porte déjà la clé, et `cfg()` laisse
    // de toute façon l'environnement primer. Une seule voie de lecture, deux intentions.
    //
    // `PLUME_FTS_COMPACT=0` est RESPECTÉ ICI AUSSI : un kill-switch qu'une sous-commande contourne
    // n'est pas un kill-switch. Dans ce cas la commande le DIT et ne fusionne rien.
    // `P4.1-v` — LE GESTE QUI FERME LE COMPTE, dans SA fonction. Publier la profondeur de la
    // quarantaine sans offrir de quoi la vider serait une RANÇON : une surface qui accuse en
    // permanence, qu'aucune action ne peut éteindre. Le corps vit hors de `main` — il ÉNUMÈRE un
    // répertoire, et une fonction qui énumère doit répondre de ce qu'elle abandonne ; la garder ici
    // ferait entrer `main` tout entier dans ce périmètre (mesuré : quatre branches d'abandon
    // préexistantes accusées d'un coup).
    if args.get(1).map(String::as_str) == Some("spool-requeue") {
        let conf = load_config();
        let spool = cfg(&conf, "PLUME_SPOOL", "/var/lib/plume/spool");
        commande_spool_requeue(&spool, args.iter().any(|a| a == "--dry-run"));
    }

    if args.get(1).map(String::as_str) == Some("fts-compact") {
        let mut conf = load_config();
        conf.entry("PLUME_FTS_COMPACT_PASSES".to_string()).or_insert_with(|| "5000".to_string());
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        // MÊME PORTE que la rétention : la compaction ÉCRIT (elle réécrit des segments d'index), donc
        // elle passe par le contrat de schéma. Une base que le daemon refuse de servir ne se fait pas
        // compacter en douce par la CLI.
        if let Err(e) = refuser_une_base_absente(&db_path, "fts-compact") {
            eprintln!("{e} — AUCUNE compaction appliquée. Arrêt propre.");
            std::process::exit(1);
        }
        let conn = match PreparedDb::open(&db_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[schema] {e} — AUCUNE compaction appliquée. Arrêt propre.");
                std::process::exit(1);
            }
        };
        let db = Arc::new(Mutex::new(conn.into_connection()));
        let issues = compactage_fts::compacter_et_journaliser(&db, &conf);
        // Le WAL de la fusion est drainé ici comme il l'est en fin de `retention_run` — sinon la
        // commande laisserait derrière elle le fichier `-wal` qu'elle vient de gonfler.
        { let c = db.lock(); crate::db_open::checkpoint_wal_tronque(&c, "boot"); }
        let rendus: i64 = issues.iter().filter_map(compactage_fts::Issue::octets_rendus).sum();
        println!("fts-compact : {rendus} octets rendus à la freelist (VACUUM non exécuté — le fichier ne rétrécit pas, la base réutilise)");
        return;
    }
    // PURGE EXPLICITE D'ÉVÉNEMENTS — sous-commande DEUX TEMPS. Sans `--confirm`, elle SIMULE : elle rend le
    // compte EXACT, la ventilation par source, un échantillon des deux extrémités, ce qu'elle NE couvre PAS,
    // et un JETON qui est l'empreinte de ce résultat. Avec `--confirm <jeton>`, elle RE-SIMULE, compare, puis
    // exécute — donc un jeton rejoué ou un contenu qui a bougé entre les deux échoue.
    //
    // POURQUOI LA CLI EST LE CHEMIN PRINCIPAL : purger, c'est détruire des preuves. Ici l'appelant possède
    // déjà la clé SQLCipher et l'accès à l'hôte — soit exactement le pouvoir qu'il faudrait pour effacer la
    // base à la main. La sous-commande n'ajoute donc AUCUNE capacité nouvelle ; elle remplace un `DELETE`
    // manuel non tracé par un chemin borné, simulé, confirmé et INSCRIT AU REGISTRE. La surface HTTP, elle,
    // ajouterait une capacité de destruction À DISTANCE : elle existe (admin-only) mais reste FERMÉE par
    // défaut (`PLUME_PURGE_API`).
    if args.get(1).map(String::as_str) == Some("purge") {
        purge_cli(&args);
        return;
    }
    if args.get(1).map(String::as_str) == Some("backup") {
        let conf = load_config();
        // P8.7-a ② — la bascule est DITE avant d'agir, y compris hors du démon : un opérateur qui
        // lance la sauvegarde à la main ne doit pas la découvrir par un refus (cf. backup/mod.rs).
        annoncer_bascule_sauvegarde(&conf);
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        // `P10.34-r` — UNE BASE ABSENTE NE SE SAUVEGARDE PAS. Avant cette garde, les deux modes ouvraient le chemin
        // (`Connection::open` le crée) : un fichier de base de 0 octet restait derrière, et la sortie 0 annonçait
        // réussie l'archive d'une base vide. Refus avant toute ouverture, comme les autres sous-commandes : rien n'est
        // créé, ni base ni archive.
        if let Err(e) = refuser_une_base_absente(&db_path, "backup") {
            eprintln!("{e} — AUCUNE sauvegarde produite. Arrêt propre.");
            std::process::exit(1);
        }
        // `backup --compress [dest]` -> enveloppe age(zstd(charge)) ; la CHARGE est un dump typé streaming
        // (défaut, aucun clair sur disque) ou une copie SQLite complète (chemin historique) — cf. backup/dump_restauration.rs.
        // `backup [dest]`            -> mode HISTORIQUE : VACUUM INTO (copie SQLCipher chiffrée, incompressible).
        let compress = args.iter().skip(2).any(|a| a == "--compress" || a == "-z");
        // premier argument positionnel (non-flag) après le sous-commande = destination.
        let dest_pos = args.iter().skip(2).find(|a| !a.starts_with('-')).cloned();
        if compress {
            let dest = dest_pos.unwrap_or_else(|| format!("{db_path}.age"));
            // F3 — destinataire age asymétrique (clé publique, non-secret) si PLUME_BACKUP_AGE_RECIPIENT posé ;
            // sinon None -> passphrase symétrique (clé SQLCipher) = comportement historique (inerte par défaut).
            let recipient = backup_age_recipient();
            match backup_compressed(&db_path, &dest, db_key().as_deref(), recipient.as_deref()) {
                Ok(st) => {
                    // v135 (#7) — SIGNAL SOC NON-PURGEABLE émis depuis la sous-commande `backup` UNIQUEMENT quand un
                    // backup SYMÉTRIQUE a réellement été produit (recipient absent). Anciennement (v134) le signal
                    // partait à tort au boot du serveur, sans qu'aucun backup ait été produit -> faux positif
                    // « posture dégradée » à chaque restart. L'ordonnanceur NATIF du serveur émet les MÊMES deux
                    // signaux (posture symétrique, exercice de restauration dû) depuis son propre cycle, après le
                    // rename qui publie l'archive, sur une seule porte (P8.25-a + P8.26-a,
                    // `server::signaler_ce_qu_implique_l_archive_publiee`). Ici le repli est PROUVÉ (le backup vient
                    // d'aboutir sans destinataire) -> signal légitime. Best-effort : un échec d'ouverture DB writer
                    // ne bloque pas le backup déjà produit.
                    // Ce signal ÉCRIT (un événement SOC) -> il passe par la porte. Best-effort DANS LES
                    // DEUX SENS : un contrat non satisfait ne casse pas le backup DÉJÀ produit, mais il
                    // n'écrit rien non plus — il le DIT, au lieu d'écrire sur un schéma inconnu.
                    // `P10.33-g` — garde DÉFENSIVE depuis `P10.34-r` : la garde d'entrée de `backup` (plus haut)
                    // refuse déjà une base absente ou vide, avant toute sauvegarde. Celle-ci ne refuse plus que si
                    // la base disparaît PENDANT la sauvegarde — une course, sans témoin déterministe en refus. Elle
                    // reste pour que la règle unique tienne aussi là : une sous-commande ne crée pas la base. Son
                    // passage (base existante, signal émis) est exécuté par sous_commandes_executees_sur_base_absente.rs ③.
                    if let Err(e) = refuser_une_base_absente(&db_path, "signal de posture post-sauvegarde") {
                        eprintln!("{e} — signal de posture NON émis.");
                    } else {
                        match PreparedDb::open(&db_path) {
                            Ok(conn) => {
                                let _ = signal_backup_symmetric_if_needed(&conn, recipient.as_deref(), now());
                                // P8.3-a — UNE ARCHIVE VIENT D'ÊTRE ÉCRITE : c'est l'instant où « depuis quand
                                // n'a-t-on rien restauré ? » se pose. Le signal part des chemins qui ÉCRIVENT une
                                // archive (ici, et le cycle natif — P8.26-a), jamais du démarrage du démon, pour
                                // la raison qui avait fait déplacer celui de v135 : une installation qui ne
                                // sauvegarde pas n'a rien à éprouver, et ne doit donc rien recevoir.
                                let _ = exercice_de_restauration::signal_apres_sauvegarde(
                                    &conn, recipient.as_deref().is_some_and(|r| !r.is_empty()), now());
                                // Une archive au destinataire NON signée : état dégradé dit dans la santé des sauvegardes.
                                let _ = emettre_le_signal_d_archive_non_signee(
                                    &conn, &st.signature, recipient.as_deref().is_some_and(|r| !r.is_empty()), now());
                            }
                            Err(e) => eprintln!("[backup] signal de posture NON émis (la base n'a pas passé le contrat de schéma : {e})"),
                        }
                    }
                    // La ligne DIT quel chemin a tourné : c'est la seule façon pour l'opérateur de savoir si ce
                    // cycle a posé une copie EN CLAIR de la base sur un disque (chemin historique) ou non (dump).
                    let (charge, clair) = if st.wrote_plaintext_to_disk {
                        ("age(zstd(sqlite))", "OUI — copie en clair matérialisée dans le staging le temps du cycle")
                    } else {
                        ("age(zstd(dump))", "non — aucun fichier en clair écrit")
                    };
                    // Les tailles sont DITES ou AVOUÉES (`P4.1-s`) : jamais un zéro à la place d'une taille illisible.
                    println!(
                        "backup (compressé+chiffré) -> {dest}  {}  format={charge}  clair-sur-disque={clair}",
                        st.phrase_des_tailles());
                        // P8.4-a — POURQUOI `dest` EST BIEN PLUS PETIT QUE LA BASE, DIT SUR PLACE.
                        // Le `ratio` ci-dessus est honnête : il compare la CHARGE à sa sortie. Mais
                        // l'exploitant, lui, compare `dest` au FICHIER de base qu'il voit sur son
                        // disque — une archive de quelques dizaines de Mio face a une base de l'ordre du
                        // Gio (constate le 2026-08-08 sur une base reelle). Sans un mot, cet ecart se
                        // lit comme « il manque des donnees ». L'explication existait deja dans
                        // `db_ventilation.rs`, mais a un endroit ou l'exploitant ne passe jamais :
                        // « promesse en prose ». On la RAPPROCHE du lecteur concerne.
                        // AUCUN ratio de reference n'est publie ici : il depend de la part d'index et
                        // de FTS, donc il varierait d'une installation a l'autre — et un chiffre
                        // grave dans le binaire perimerait sans que personne le voie.
                        if !st.wrote_plaintext_to_disk {
                            println!(
                                "  NB : la charge est un dump LOGIQUE — lignes + DDL, mais SANS le contenu \
des index, les tables shadow FTS5 ni les pages libres, tous RECONSTRUITS a la restauration. \
`dest` sera donc bien plus petit que le fichier de base : ce n'est pas une perte. Comparer les \
deux compare une PARTIE a un TOUT (mecanisme detaille dans db_ventilation.rs)."
                            );
                        }
                }
                Err(e) => {
                    eprintln!("backup --compress : {e}");
                    std::process::exit(1);
                }
            }
        } else {
            // sauvegarde compacte (VACUUM INTO) -> copie cohérente même DB ouverte
            let dest = dest_pos.unwrap_or_else(|| format!("{db_path}.bak"));
            // SANS CONTRAT, assumé (même raison que `backup --compress` ci-dessus) : sauvegarder une
            // base ABÎMÉE est précisément ce qu'on veut pouvoir faire — c'est ce que le message de refus
            // du daemon demande à l'opérateur AVANT de réparer.
            match open_db_without_schema_contract(&db_path).and_then(|c| c.execute("VACUUM INTO ?1", params![dest]).map(|_| ())) {
                Ok(_) => println!("backup -> {dest}"),
                Err(e) => {
                    eprintln!("backup: {e}");
                    std::process::exit(1);
                }
            }
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("restore") {
        // `restore <src.age> [dest_db] [--force]` : déchiffre+décompresse <src> (age(zstd(charge)), les DEUX
        // charges reconnues à leur marqueur de tête — dump typé ou copie SQLite)
        // puis re-chiffre en SQLCipher vers [dest_db] (défaut = PLUME_DB). REFUSE d'écraser sans --force.
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        let force = args.iter().skip(2).any(|a| a == "--force" || a == "-f");
        let positionals: Vec<String> = args.iter().skip(2).filter(|a| !a.starts_with('-')).cloned().collect();
        let src = match positionals.first() {
            Some(s) => s.clone(),
            None => {
                eprintln!("usage : plume-daemon restore <src.age> [dest_db] [--force] [--allow-unsigned] [--allow-revoked-signer=<empreinte>]");
                std::process::exit(2);
            }
        };
        // LA SIGNATURE DE L'ÉMETTEUR : clés de confiance de PLUME_BACKUP_TRUSTED_SIGNERS, clés révoquées de
        // PLUME_BACKUP_REVOKED_SIGNERS, `--allow-unsigned` qui admet une archive NON signée (jamais un signataire inconnu,
        // révoqué, ni une signature invalide) et `--allow-revoked-signer=<empreinte>` qui admet la seule clé révoquée nommée.
        let politique = match politique_de_la_sous_commande_restore(&args) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("restore : {e}");
                std::process::exit(1);
            }
        };
        let dest_db = positionals.get(1).cloned().unwrap_or(db_path);
        // F3 — identité age PRIVÉE (escrow, hors-cluster) fournie au DR via PLUME_BACKUP_AGE_IDENTITY[_FILE] ;
        // None -> déchiffrement passphrase (anciens backups symétriques). age auto-détecte selon l'en-tête.
        let identity = backup_age_identity();
        match restaurer_une_archive(&src, &dest_db, db_key().as_deref(), force, identity.as_ref(), &politique) {
            // Une archive non signée dont la signature n'était pas exigée (phrase de passe, aucune clé de confiance)
            // garde la ligne d'avant ; tout autre état de la signature y est dit.
            Ok(IssueDeSignature::NonSignee) => println!("restore -> {dest_db}  (depuis {src})  [SQLCipher rejouable]"),
            Ok(issue) => println!("restore -> {dest_db}  (depuis {src})  [SQLCipher rejouable]  {}", issue.phrase()),
            Err(e) => {
                eprintln!("restore : {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    // LA PAIRE DE SIGNATURE DES ARCHIVES : la clé PRIVÉE va dans le fichier de `--out` (créé en 0600, un fichier
    // existant est refusé), seule la clé PUBLIQUE est affichée, sur la sortie standard. La clé privée n'est jamais
    // affichée, journalisée, ni passée en argument.
    if args.get(1).map(String::as_str) == Some("backup-signing-keygen") {
        let chemin = match args.iter().position(|a| a == "--out").and_then(|i| args.get(i + 1)) {
            Some(c) => c.clone(),
            None => {
                eprintln!("usage : plume-daemon backup-signing-keygen --out <fichier>");
                std::process::exit(2);
            }
        };
        match generer_une_paire_de_signature(&chemin) {
            Ok(publique) => {
                println!("{publique}");
                eprintln!(
                    "backup-signing-keygen : clé privée écrite dans {chemin} (0600). Posez {CLE_BACKUP_SIGNING_KEY_FILE}={chemin} \
                     sur le nœud qui sauvegarde ; gardez la clé publique ci-dessus avec l'identité de séquestre et posez-la dans \
                     {CLE_BACKUP_TRUSTED_SIGNERS} là où l'on restaure.");
            }
            Err(e) => {
                eprintln!("backup-signing-keygen : {e} — aucune paire engendrée.");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("backup-verify") {
        // F3 — `backup-verify <src.age>` : contrôle STRUCTUREL (en-tête age v1 + stanza + taille) toujours ;
        // vérif COMPLÈTE (déchiffre+ouvre) seulement si l'identité requise est dispo EN cluster (Symmetric =
        // PLUME_DB_KEY ; Asymmetric = PLUME_BACKUP_AGE_IDENTITY escrow, normalement ABSENTE -> structurel-seul).
        // Sortie 0 = structurellement valide (full_verified indiqué) ; 1 = corrompu/illisible.
        let positionals: Vec<String> = args.iter().skip(2).filter(|a| !a.starts_with('-')).cloned().collect();
        let src = match positionals.first() {
            Some(s) => s.clone(),
            None => { eprintln!("usage : plume-daemon backup-verify <src.age>"); std::process::exit(2); }
        };
        let identity = backup_age_identity();
        let politique = match politique_de_verification_reglee() {
            Ok(p) => p,
            Err(e) => { eprintln!("backup-verify : {e}"); std::process::exit(1); }
        };
        match verifier_une_archive(&src, db_key().as_deref(), identity.as_ref(), &politique) {
            Ok(VerificationDArchive { genre: kind, contenu, signature }) => {
                println!("backup-verify -> {src}  kind={kind:?}  full_decrypt_verified={}{}",
                    contenu.is_some(),
                    if contenu.is_some() { String::new() } else { format!("  (structurel-seul — {})", backup::phrase_de_sequestre()) });
                // LA SIGNATURE : jugée quand la charge a été relue, sinon NON VÉRIFIÉE, et c'est dit.
                match &signature {
                    Some(s) => println!("signature : {}", s.phrase()),
                    None => println!("{PHRASE_SIGNATURE_NON_VERIFIEE}"),
                }
                // P8.3-a — UNE VÉRIFICATION COMPLÈTE EST UN EXERCICE DE RESTAURATION, et elle en émet
                // l'ATTESTATION. Une ligne, sur la sortie standard, qui traverse l'isolement de la machine
                // d'exercice sans qu'aucune clé ne fasse le voyage inverse :
                //   plume-daemon backup-verify <archive>   (hors ligne, avec l'identité d'escrow)
                //   … | plume-daemon restore-drill record  (sur le nœud, qui n'a jamais vu l'identité)
                // Les DEUX branches s'impriment (`P4.1-r`) : une vérification structurelle seule ne produit
                // PAS d'attestation, et la ligne qui le dit ne doit pas manquer — une attestation absente
                // sans phrase se lirait comme une ligne oubliée, pas comme un exercice qui n'a pas eu lieu.
                match contenu {
                    Some(c) => {
                        println!("contenu restauré : {} table(s), {} ligne(s){}{}",
                            c.tables, c.lignes,
                            c.plus_grande.as_ref().map(|(t, n)| format!(", plus grande `{t}` ({n})")).unwrap_or_default(),
                            c.schema_version.as_ref().map(|v| format!(", schema_version={v}")).unwrap_or_default());
                        let octets = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
                        let archive = std::path::Path::new(&src).file_name()
                            .map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| src.clone());
                        let ex = exercice_de_restauration::Exercice {
                            ts: now(), archive, archive_octets: octets, chiffrement: kind,
                            tables: c.tables, lignes: c.lignes,
                        };
                        match &signature {
                            Some(s) => println!("{}", ex.attestation_avec_signature(s.mot())),
                            None => println!("{}", ex.attestation()),
                        }
                    }
                    None => println!("contenu restauré : NON VÉRIFIÉ (structurel-seul) — aucune attestation d'exercice n'est émise"),
                }
            }
            Err(e) => { eprintln!("backup-verify : {e}"); std::process::exit(1); }
        }
        return;
    }
    // P8.3-a — LE SUIVI DE L'EXERCICE DE RESTAURATION. Deux gestes, aucun secret :
    //   `restore-drill record`  lit une attestation sur STDIN (ligne `PLUME-EXERCICE-RESTAURATION-1 {…}`,
    //                           produite par une vérification COMPLÈTE réussie) et l'enregistre ;
    //   `restore-drill status`  dit l'état et SORT EN 3 si un exercice est dû — un code de sortie, pas une
    //                           phrase, pour qu'une tâche planifiée puisse en faire un dead-man's switch.
    // `P9.6-a` — LE GESTE EXPLICITE, ET LE SEUL. Le DÉMARRAGE ne convertit JAMAIS une base existante :
    // il refuse de démarrer et NOMME cette commande. Tout le contrat vit dans
    // `convertir_la_base_au_repos`, qui refuse à la première précondition non tenue et laisse
    // l'original intact à CHAQUE point de sortie — la copie vit sous un nom que le démon n'ouvre
    // jamais, et un unique `rename` atomique fait la bascule. Ce qui est vérifié AVANT de basculer est
    // IMPRIMÉ, pour que l'exploitant lise ce qui a été prouvé et non un mot rassurant.
    if args.get(1).map(String::as_str) == Some("chiffrer-au-repos") {
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        match convertir_la_base_au_repos(&conf, &db_path) {
            Ok(IssueConversion::DejaChiffree) => println!(
                "chiffrer-au-repos : {db_path} s'ouvre déjà avec la clé configurée — rien à faire, aucun fichier touché."),
            Ok(IssueConversion::Convertie(r)) => {
                println!("chiffrer-au-repos : {db_path} est CHIFFRÉE AU REPOS.");
                println!("  vérifié AVANT la bascule : {} objets de schéma, {} tables de données, {} lignes, {} entrées de journal inaltérable",
                    r.objets_de_schema, r.tables, r.lignes, r.entrees_ledger);
                println!("  archive de sécurité VÉRIFIÉE PAR RESTAURATION : {} ({} lignes relues)", r.archive, r.lignes_restaurees);
                println!("  IL N'Y A PAS DE RETOUR ARRIÈRE : ce produit ne sait pas déchiffrer une base au repos.");
            }
            Err(e) => { eprintln!("chiffrer-au-repos : {e}"); std::process::exit(1); }
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("restore-drill") {
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        // L'installation séquestre-t-elle hors du nœud ? C'est ce qui décide si un exercice SYMÉTRIQUE
        // (déchiffrable ici) clôt l'obligation ou non — dérivé du réglage qui produit les archives, jamais
        // d'une déclaration séparée qui pourrait diverger.
        let escrow = backup_age_recipient().is_some();
        match args.get(2).map(String::as_str) {
            Some("record") => {
                use std::io::Read;
                let mut txt = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut txt) {
                    eprintln!("restore-drill record : lecture de l'attestation sur stdin : {e}");
                    std::process::exit(2);
                }
                let ex = match exercice_de_restauration::Exercice::depuis_texte(&txt) {
                    Ok(x) => x,
                    Err(e) => { eprintln!("restore-drill record : {e}"); std::process::exit(1); }
                };
                let signature = match exercice_de_restauration::Exercice::signature_attestee(&txt) {
                    Ok(s) => s,
                    Err(e) => { eprintln!("restore-drill record : {e}"); std::process::exit(1); }
                };
                // L'attestation ÉCRIT dans la base : elle passe par la porte, comme tout le reste.
                if let Err(e) = refuser_une_base_absente(&db_path, "restore-drill record") {
                    eprintln!("{e} — attestation NON enregistrée.");
                    std::process::exit(1);
                }
                let conn = match PreparedDb::open(&db_path) {
                    Ok(c) => c,
                    Err(e) => { eprintln!("[schema] {e} — attestation NON enregistrée."); std::process::exit(1); }
                };
                match exercice_de_restauration::enregistrer_avec_signature(&conn, &ex, signature, now()) {
                    Ok(()) => println!(
                        "exercice de restauration enregistré : archive={} chiffrement={} tables={} lignes={} signature={}",
                        ex.archive, exercice_de_restauration::mot_du_chiffrement(ex.chiffrement), ex.tables, ex.lignes,
                        signature.unwrap_or("non_dite")),
                    Err(e) => { eprintln!("restore-drill record : {e}"); std::process::exit(1); }
                }
            }
            Some("status") | None => {
                let conn = match open_db_without_schema_contract(&db_path) {
                    Ok(c) => c,
                    Err(e) => { eprintln!("restore-drill status : ouverture {db_path} : {e}"); std::process::exit(1); }
                };
                let dernier = exercice_de_restauration::dernier_exercice(&conn);
                let etat = exercice_de_restauration::etat(
                    dernier.as_ref(), escrow, now(), exercice_de_restauration::age_max_s());
                println!("restore-drill : {} — {}", etat.mot(), etat.detail());
                if escrow { println!("identité de séquestre (asymétrique) : détenteur {}", backup::detenteur_du_sequestre()); }
                match &dernier {
                    Some(d) => println!("dernier exercice : archive={} chiffrement={} tables={} lignes={}",
                        d.archive, exercice_de_restauration::mot_du_chiffrement(d.chiffrement), d.tables, d.lignes),
                    None => println!("dernier exercice : AUCUN enregistré"),
                }
                // Le VERDICT est le code de sortie : 0 = éprouvé récemment, 3 = un exercice est dû.
                if etat.en_retard() { std::process::exit(3); }
            }
            Some(autre) => {
                eprintln!("restore-drill : sous-commande inconnue {autre:?} — usage : plume-daemon restore-drill <status|record>");
                std::process::exit(2);
            }
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("backup-prune-plan") {
        // RÉTENTION GFS À PALIERS — logique de SÉLECTION PURE (aucun accès S3/mc/suppression ici : le
        // sidecar garde `mc`). Lit les NOMS d'objets sur STDIN (un par ligne — le sidecar y pipe la sortie
        // `mc ls`), écrit sur STDOUT UNIQUEMENT les noms à SUPPRIMER (un par ligne -> `mc rm` un-par-un côté
        // sidecar = un seul DeleteObject, jamais récursif/multi -> pas de faux T1490). Tous les logs -> STDERR.
        // Paramètres (P8.7-a : `env > fichier PLUME_CONFIG > défaut`, comme tout le reste) :
        // PLUME_BACKUP_{DENSE,DAILY,WEEKLY}_DAYS + PLUME_BACKUP_PREMIGRATE_KEEP (défauts 2/14/90/2 ; le
        // dernier borne séparément les `premigrate-*` ET les `plume-<TS>-preschema<N>` de l'exploitant, P4.4-l).
        use std::io::BufRead;
        let params = GfsParams::depuis_la_configuration();
        let names: Vec<String> = std::io::stdin().lock().lines()
            .map_while(Result::ok)
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        let plan = backup_prune_plan(&names, now(), &params);
        eprintln!(
            "[backup-prune-plan] entrées={} à_supprimer={}  (dense={}j daily={}j weekly={}j premigrate_keep={})",
            names.len(), plan.len(), params.dense_days, params.daily_days, params.weekly_days, params.premigrate_keep);
        // STDOUT = SEULEMENT les noms à supprimer (contrat : rien d'autre ne sort sur stdout).
        let mut out = String::new();
        for name in &plan { out.push_str(name); out.push('\n'); }
        print!("{out}");
        return;
    }
    if args.get(1).map(String::as_str) == Some("backup-classify") {
        // `P4.4-n` — LA CLASSE D'UN NOM, DEMANDÉE AU PRODUIT AU LIEU D'ÊTRE RECOPIÉE CHEZ L'APPELANT.
        // Appel DIRECT de `classify_backup_name`, comme `backup-prune-plan` : aucune base ouverte,
        // aucun credential, aucun accès réseau ou disque — seulement des noms lus et un mot rendu.
        //
        // ENTRÉE : les noms en ARGUMENTS, ou (si aucun) un nom par ligne sur STDIN — la même forme
        // que `backup-prune-plan`, pour qu'un listage `mc ls` s'y pipe sans adaptation.
        // STDOUT : une ligne « <nom> <classe> » par nom, DANS L'ORDRE D'ENTRÉE, nom rendu VERBATIM.
        //          Rien d'autre ne sort sur stdout (les logs vont sur stderr).
        //
        // LE VERDICT EST LE CODE DE SORTIE, ET C'EST DÉLIBÉRÉ (même patron que `restore-drill`) :
        //   0 = tous les noms lus tombent dans une classe que la rétention SAIT borner ;
        //   3 = au moins un nom est impérissable (`inclassable`) — il ne serait JAMAIS purgé ;
        //   2 = rien n'a été mesuré (aucun nom lu), ou l'argument n'est pas reconnu par ce binaire.
        // L'appelant n'a donc AUCUN mot à connaître pour décider : il lit le code. Les mots ne lui
        // servent qu'à NOMMER la classe à l'exploitant, jamais à conclure — ce qui est précisément ce
        // qui évite qu'ils soient retranscrits ailleurs.
        //
        // « RIEN LU » N'EST PAS « TOUT VA BIEN ». Une entrée vide sortait en 0 avec zéro ligne si on
        // recopiait le patron de `backup-prune-plan` (où « aucun nom à supprimer » est un vrai vide).
        // Ici l'absence de nom veut dire que la mesure n'a pas eu lieu : elle sort en 2.
        use std::io::BufRead;
        let noms: Vec<String> = if args.len() > 2 {
            args[2..].iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
        } else {
            std::io::stdin().lock().lines()
                .map_while(Result::ok)
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        };
        // LA DÉCISION EST AILLEURS ET ELLE EST PURE (`backup_classify_rendu`, backup/retention.rs) :
        // ce bloc ne fait que LIRE, ÉCRIRE et SORTIR. C'est ce qui rend le verdict éprouvable sans
        // binaire — la même séparation que `backup_prune_plan` / son bloc de dispatch.
        let (out, imperissables, code) = backup_classify_rendu(&noms);
        if code == 2 {
            eprintln!(
                "backup-classify : AUCUN nom lu (ni argument, ni ligne non vide sur stdin) — rien n'a \
                 été mesuré, et « rien mesuré » n'est pas « classé ». \
                 Usage : plume-daemon backup-classify <nom>… (ou un nom par ligne sur stdin)."
            );
            std::process::exit(2);
        }
        eprintln!("[backup-classify] noms={} inclassables={imperissables}", noms.len());
        print!("{out}");
        if code != 0 { std::process::exit(code); }
        return;
    }
    // TIER FROID 2-TIER BACKUP (#18) — sous-commande `cold-backup-plan`, MIROIR de `backup-prune-plan` (logique de
    // SÉLECTION PURE, aucun accès S3/mc/copie ici : le sidecar garde `mc`). Le tier froid est déjà zstd + chiffré
    // age (AEAD) + IMMUABLE dès qu'un jour-file est scellé -> le backup cold = COPIE VERBATIM INCRÉMENTALE des
    // fichiers NOUVELLEMENT scellés absents du remote. Lit les CLÉS d'objets DÉJÀ présentes au remote sur STDIN
    // (une/ligne — le sidecar y pipe sa sortie `mc ls --recursive` ; forme facultative `P10.34-t` : la clé, une
    // tabulation, puis le SHA-256 hexadécimal de l'objet, qui établit le contenu de la copie présente ; la clé seule
    // d'un jour scellé avec condensé laisse sa copie « non confirmée », dite sur STDERR), écrit sur STDOUT UNIQUEMENT `<chemin local>\t
    // <clé objet>` par fichier À COPIER (le sidecar exécute le `mc cp` un-par-un). Tous les logs -> STDERR.
    //
    // POSTURE DE CONFIANCE (identique à backup-prune-plan) : ZÉRO credential S3, ZÉRO copie/suppression dans le
    // daemon — il ne fait qu'ÉMETTRE des chemins. EXEMPT de PLUME_BACKUP_REQUIRE_ASYMMETRIC : le tier froid est
    // symétrique PAR CONCEPTION (escrow VERBATIM = option a), pas un repli dégradé -> ce gate (qui vise le hot
    // node-déchiffrable) NE s'applique PAS ici. DR : restaurer le tier froid depuis l'escrow EXIGE la clé du TENANT
    // (domaine Vault, la même clé SQLCipher dont dérive l'AEAD cold) ; l'escrow ASYMÉTRIQUE ne couvre QUE le hot.
    // Gaté `#[cfg(feature = "cold_tier")]` -> sans la feature la sous-commande N'EXISTE PAS (mode 0 byte-identique).
    #[cfg(feature = "cold_tier")]
    if args.get(1).map(String::as_str) == Some("cold-backup-plan") {
        use std::io::BufRead;
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        // Racine cold = MÊME dérivation par-tenant que l'aging (cold_root) -> jamais de divergence de chemin.
        let cold_dir = cold_store::cold_root(&conf, &db_path);
        // tenant_prefix : cette sous-commande tourne pour le TENANT DÉFAUT (PLUME_DB), comme `backup`/`backup-verify`
        // -> préfixe "default". Un escrow MULTI-TENANT (mode PLUME_MULTI_TENANT) itérerait les tenants et passerait
        // un préfixe stable par-tenant (basename du db_path) ; hors périmètre de ce sidecar mono-tenant.
        let tenant_prefix = "default";
        // Clés objets DÉJÀ au remote (STDIN) -> l'ensemble à partir duquel on calcule le DELTA à copier. `P10.34-t` —
        // une ligne peut porter, après une tabulation, le SHA-256 de l'objet (`cold_store::lire_les_cles_distantes`) :
        // c'est ce qui établit, pour cet exécutant qui seul lit la destination, le contenu d'une copie présente.
        let distantes = cold_store::lire_les_cles_distantes(std::io::stdin().lock().lines().map_while(Result::ok));
        let remote_keys = distantes.cles;
        // Ouvre la base du tenant (clé SQLCipher) pour lire l'index cold_seal (métadonnées ; AUCUNE clé de
        // DÉCHIFFREMENT cold requise -> on ne lit AUCUN fichier Parquet). Garde de lisibilité : une clé fausse
        // ferait retourner un plan VIDE silencieux (= trou d'escrow) -> on ÉCHOUE bruyamment (exit 1).
        // SANS CONTRAT, assumé : ce plan est un CALCUL DE SAUVEGARDE (SELECT sur l'index cold_seal).
        // Le refuser sur une base au schéma inattendu ferait sauter l'escrow du tier froid au moment
        // exact où la base va mal — soit un TROU de sauvegarde, la panne qu'on veut le moins.
        let conn = match open_db_without_schema_contract(&db_path) {
            Ok(c) => c,
            Err(e) => { eprintln!("[cold-backup-plan] ouverture DB {db_path} : {e}"); std::process::exit(1); }
        };
        if let Err(e) = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)) {
            eprintln!("[cold-backup-plan] base illisible (clé PLUME_DB_KEY incorrecte ?) : {e}");
            std::process::exit(1);
        }
        // Borné par la rétention à l'heure courante, comme la passe de vieillissement ; ce que le plan n'a pas pu
        // établir (index non lu, rétention illisible) ou a écarté (jours expirés) est dit sur STDERR, une ligne par
        // fait, et un index non lu sort en 1 : un STDOUT vide n'y vaut pas « rien à copier ».
        let plan = cold_store::cold_backup_plan(&conn, &conf, now(), &cold_dir, tenant_prefix, &remote_keys);
        // `P10.34-t` — les copies présentes que le condensé donné de l'objet établit sortent des non confirmées.
        let mut plan = plan;
        let etablies = plan.confirmer_par_les_condenses_distants(&distantes.condenses);
        eprintln!(
            "[cold-backup-plan] remote_keys={} à_copier={} contenus_établis_par_condensé={etablies}  cold_dir={}  tenant_prefix={tenant_prefix}",
            remote_keys.len(), plan.items.len(), cold_dir.display());
        if distantes.condenses_illisibles > 0 {
            eprintln!(
                "[cold-backup-plan] {} ligne(s) d'entrée dont le second champ n'est pas un SHA-256 hexadécimal : clé(s) tenue(s) présente(s), contenu non établi",
                distantes.condenses_illisibles
            );
        }
        for aveu in plan.etat.aveux() {
            eprintln!("[cold-backup-plan] {aveu}");
        }
        // Ce que le disque oppose à l'index (fichier sans ligne `cold_seal`, ligne sans fichier) : dit, sortie inchangée.
        for aveu in plan.ecarts.aveux() {
            eprintln!("[cold-backup-plan] {aveu}");
        }
        // `P10.34-t` — ce que le plan sait du contenu : jours scellés sans condensé, copies présentes dont le contenu
        // n'est pas établi (ce plan ne voit que des clés : il ne les émet pas, il les dit), fichiers mis de côté.
        for aveu in plan.contenu.aveux() {
            eprintln!("[cold-backup-plan] {aveu}");
        }
        if plan.contenu.copies_non_confirmees > 0 {
            eprintln!("[cold-backup-plan] {}", cold_store::MOYEN_D_ETABLIR_UNE_COPIE);
        }
        // STDOUT = SEULEMENT `<chemin local>\t<clé objet>` par fichier à copier (contrat : rien d'autre sur stdout).
        let mut out = String::new();
        for item in &plan.items {
            out.push_str(&item.local.to_string_lossy());
            out.push('\t');
            out.push_str(&item.key);
            out.push('\n');
        }
        print!("{out}");
        let code = plan.code_de_sortie();
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    // `P7.20-f` — L'EXÉCUTANT du plan d'escrow froid, pour le mode HÔTE : `plume-backup.timer` joue
    // `cold-escrow <destination>` après la sauvegarde de la base (`collectors/backup.sh`) et met les
    // jours-files scellés à l'abri sous `<destination>/cold/…` — copie verbatim incrémentale, jamais de
    // suppression. MÊME exécutant que le planificateur natif après chaque cycle (`server::sauvegarde_planifiee`) :
    // un seul code, deux moments. Sortie 2 sans destination, 1 si au moins une copie a échoué ou si l'index
    // cold_seal n'a pas été lu (l'unité système le voit), 0 sinon — y compris quand il n'y a rien à copier, ce
    // qui est dit sur la sortie d'erreur. Les jours au-delà de la rétention sont écartés et comptés.
    // Même ouverture SANS contrat que `cold-backup-plan`, pour la même raison : refuser une base au schéma
    // inattendu ferait sauter l'escrow au moment exact où la base va mal.
    #[cfg(feature = "cold_tier")]
    if args.get(1).map(String::as_str) == Some("cold-escrow") {
        let Some(destination) = args.get(2).filter(|a| !a.starts_with('-')).cloned() else {
            eprintln!("usage : plume-daemon cold-escrow <destination>   (le répertoire des sauvegardes ; les jours froids vont sous <destination>/cold)");
            std::process::exit(2);
        };
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        let cold_dir = cold_store::cold_root(&conf, &db_path);
        let conn = match open_db_without_schema_contract(&db_path) {
            Ok(c) => c,
            Err(e) => { eprintln!("[cold-escrow] ouverture DB {db_path} : {e}"); std::process::exit(1); }
        };
        if let Err(e) = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)) {
            eprintln!("[cold-escrow] base illisible (clé PLUME_DB_KEY incorrecte ?) : {e}");
            std::process::exit(1);
        }
        let rendu = cold_store::mettre_a_l_abri_les_jours_froids(&conn, &conf, now(), &cold_dir, "default", std::path::Path::new(&destination));
        eprintln!("[cold-escrow] {}  cold_dir={}  destination={destination}", rendu.phrase(), cold_dir.display());
        let code = rendu.code_de_sortie();
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    // `P10.13-a` — L'INSTRUMENT QUI MANQUAIT. La passe horaire de vieillissement lisait presque toute la
    // base (près d'un Gio) et tenait `db.lock()` des dizaines de secondes pour découvrir quelques centaines
    // de lignes de travail (mesuré sur une base réelle les 2026-08-10/11), et LA CAUSE N'EST PAS ÉTABLIE :
    // une réplique locale fidèle rend le même travail en moins d'une seconde avec un plan indexé, donc
    // elle ne reproduit PAS le plan observé. Cette sous-commande sert à LIRE ce
    // plan sur la base VIVANTE — avant toute « correction », qui serait sinon un remède sans diagnostic.
    //
    // ELLE N'ACCEPTE AUCUN SQL (ce serait une surface d'attaque neuve, et le projet a déjà une clé
    // là-dessus : le SQL brut est gaté admin + authorizer). Elle rejoue LES ÉNONCÉS DE LA PASSE, DÉRIVÉS
    // DU MÊME CODE (`cold_store::enonces`), avec les bornes que la passe calcule (`Bande`) — un énoncé de
    // lecture qui réapparaîtrait en dur dans `aging`/`seal`/`writer` fait rougir un scanner de source.
    //
    // LECTURE SEULE PROUVÉE : `SQLITE_OPEN_READ_ONLY` + authorizer DÉFAUT-DENY (Read/Select/Function
    // seuls), aucun `ANALYZE` (il écrirait `sqlite_stat1` et changerait le plan qu'on mesure), aucun
    // `PRAGMA` d'écriture, aucun `EXPLAIN` qui exécute. Processus SÉPARÉ ouvrant sa PROPRE connexion en
    // lecture seule : en WAL, il ne prend pas le verrou d'écriture et ne gèle pas l'ingest — même posture
    // que `db-stats`. Gaté `#[cfg(feature = "cold_tier")]` -> sans la feature, la branche N'EXISTE PAS.
    #[cfg(feature = "cold_tier")]
    if args.get(1).map(String::as_str) == Some("cold-aging-plan") {
        if args.iter().skip(2).any(|a| a == "-h" || a == "--help") {
            println!(
                "usage : plume-daemon cold-aging-plan\n  \
                 Rend, pour CHAQUE enonce que la passe de vieillissement execute : son EXPLAIN QUERY PLAN,\n  \
                 sa duree, le nombre de lignes rendues et les compteurs SQLITE_STMTSTATUS (balayage, tris,\n  \
                 index transitoires, pas de machine virtuelle).\n  \
                 LECTURE SEULE : SQLITE_OPEN_READ_ONLY + authorizer defaut-deny. Aucun SQL en argument :\n  \
                 les enonces sont DERIVES du code de la passe, jamais retapes.\n  \
                 Base = $PLUME_DB (defaut /var/lib/plume/db/plume.db).\n  \
                 Codes de sortie : 0 = rapport rendu · 2 = base illisible (aucun chiffre publie)."
            );
            return;
        }
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        match cold_store::cold_aging_plan(&conf, &db_path) {
            Ok(rapport) => print!("{rapport}"),
            // FAIL-CLOSED : un rapport vide se lirait « il n'y a rien à voir » au lieu de « je n'ai rien
            // pu mesurer » — c'est exactement la famille de défauts que cette campagne ferme.
            Err(e) => {
                eprintln!("cold-aging-plan: {e}");
                std::process::exit(2);
            }
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("migrate-check") {
        // #23 — migrate-check : compare le schéma LIVE (meta.schema_version) à CODE_SCHEMA_MAX SANS migrer ni
        // écrire. But : un initContainer peut SAUTER le snapshot pré-migrate (coûteux) quand aucune migration
        // ne tournera. LECTURE SEULE (open read-only), rapide, AUCUN effet de bord.
        //   Exit 0 = migration EN ATTENTE (live < CODE_SCHEMA_MAX) -> l'appelant DOIT faire le snapshot pré-migrate ;
        //   Exit 1 = À JOUR (live >= CODE_SCHEMA_MAX)              -> aucune migration -> snapshot INUTILE ;
        //   Exit 2 = ERREUR (base introuvable/illisible)          -> l'appelant décide (fail-safe : faire le snapshot).
        if args.iter().skip(2).any(|a| a == "-h" || a == "--help") {
            println!(
                "usage : plume-daemon migrate-check\n  \
                 Compare meta.schema_version (LIVE) a CODE_SCHEMA_MAX={CODE_SCHEMA_MAX} SANS migrer (lecture seule, aucun effet de bord).\n  \
                 Base = $PLUME_DB (defaut /var/lib/plume/db/plume.db).\n  \
                 Codes de sortie :\n    \
                 0 = migration EN ATTENTE (live < {CODE_SCHEMA_MAX}) -> snapshot pre-migrate REQUIS\n    \
                 1 = A JOUR           (live >= {CODE_SCHEMA_MAX}) -> snapshot pre-migrate INUTILE\n    \
                 2 = ERREUR (base illisible/introuvable) -> l'appelant decide"
            );
            return;
        }
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        // Ouverture STRICTEMENT read-only (SQLITE_OPEN_READ_ONLY) + clé SQLCipher si présente -> aucune
        // écriture, aucun WAL-checkpoint, aucune migration.
        let conn = match Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(c) => {
                apply_key(&c);
                c
            }
            Err(e) => {
                eprintln!("migrate-check: ouverture read-only {db_path}: {e} [exit 2]");
                std::process::exit(2);
            }
        };
        let _ = sqlite_plafond::armer(&conn);
        // `P10.20-f` — LA PORTE À SENS UNIQUE LIT LA MÊME VALEUR QUE LE DÉMON, donc elle a hérité du
        // même repli : sur une base dont `meta` est illisible, cette sous-commande imprimait
        // « schema LIVE=1 » et sortait 0. La DIRECTION était fail-safe par accident (0 = « fais le
        // snapshot »), mais le chiffre était INVENTÉ et se lit « base très ancienne » — exactement ce
        // qu'un opérateur ne peut pas reconnaître comme faux. Le code 2 est le slot que l'aide
        // documente déjà pour « base illisible » : on le rend atteignable, et on ne publie aucun
        // chiffre. Une base NEUVE et la forme legacy sans ligne restent en 0 (migration en attente).
        let live = match lire_l_estampille_de_schema(&conn) {
            EstampilleDeSchema::Lue(v) => v,
            EstampilleDeSchema::BaseNeuve | EstampilleDeSchema::JamaisEstampillee => 1,
            EstampilleDeSchema::NonLue(cause) => {
                eprintln!(
                    "[migrate-check] {cause} AUCUN chiffre n'est publié — l'appelant décide \
                     (fail-safe : faire le snapshot pre-migrate) [exit 2]"
                );
                std::process::exit(2);
            }
        };
        if live < CODE_SCHEMA_MAX {
            eprintln!("[migrate-check] schema LIVE={live} < CODE_SCHEMA_MAX={CODE_SCHEMA_MAX} -> migration EN ATTENTE (snapshot pre-migrate REQUIS) [exit 0]");
            std::process::exit(0);
        }
        eprintln!("[migrate-check] schema LIVE={live} >= CODE_SCHEMA_MAX={CODE_SCHEMA_MAX} -> A JOUR (snapshot pre-migrate inutile) [exit 1]");
        std::process::exit(1);
    }
    if args.get(1).map(String::as_str) == Some("db-stats") {
        // db-stats : rapport LECTURE SEULE de l'occupation disque SQLite. Sert à DÉCIDER si un reclaim
        // (VACUUM / auto_vacuum=INCREMENTAL) vaut le coup : en régime permanent (ingest ≈ purge) SQLite
        // RÉUTILISE les pages libérées -> freelist petite -> reclaim marginal. Open read-only + clé
        // SQLCipher, AUCUN effet de bord, AUCUN WAL-checkpoint (lecteur concurrent sûr en WAL).
        let conf = load_config();
        let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
        let conn = match Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(c) => { apply_key(&c); c }
            Err(e) => { eprintln!("db-stats: ouverture read-only {db_path}: {e}"); std::process::exit(2); }
        };
        let _ = sqlite_plafond::armer(&conn);
        let q = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(-1) };
        // FAIL-CLOSED : une base ILLISIBLE (clé absente/incorrecte -> SQLCipher rend « file is not a
        // database » à la PREMIÈRE lecture) rendait jusqu'ici un rapport de ZÉROS — qui se lit
        // « base vide », pas « je n'ai rien pu lire ». Un instrument qui ne peut pas mesurer doit le
        // DIRE : c'est exactement la famille de défauts que cette campagne ferme. (Constaté le
        // 2026-08-05 en lançant db-stats sans la clé.)
        if let Err(e) = conn.query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0)) {
            eprintln!(
                "db-stats: base ILLISIBLE ({db_path}) : {e}\n  \
                 Cause la plus fréquente : PLUME_DB_KEY absente ou incorrecte (base SQLCipher).\n  \
                 AUCUN chiffre n'est publié — un rapport de zéros se lirait comme une base vide."
            );
            std::process::exit(2);
        }
        let page_size = q("PRAGMA page_size").max(0);
        let page_count = q("PRAGMA page_count").max(0);
        let freelist = q("PRAGMA freelist_count").max(0);
        let av = q("PRAGMA auto_vacuum"); // 0=none 1=full 2=incremental
        let total = page_size * page_count;
        let free = page_size * freelist;
        let events = conn.query_row("SELECT COUNT(*) FROM event", [], |r| r.get::<_, i64>(0)).unwrap_or(-1);
        let pct = if total > 0 { free as f64 * 100.0 / total as f64 } else { 0.0 };
        let mib = |b: i64| b as f64 / (1024.0 * 1024.0);
        println!("db-stats {db_path}");
        println!("  page_size={page_size} page_count={page_count} auto_vacuum={av} (0=none 1=full 2=incremental)");
        println!("  total    = {:.1} MiB ({total} o)", mib(total));
        println!("  freelist = {:.1} MiB ({free} o, {pct:.1}% RÉCUPÉRABLE par VACUUM)", mib(free));
        println!("  live     = {:.1} MiB", mib(total - free));
        println!("  events   = {events}");
        // VENTILATION OPT-IN. `dbstat` PARCOURT toutes les pages : MESURÉ le 2026-08-09 sur une base
        // réelle, **une vingtaine de secondes par Gio** (SQLCipher, pod limité à deux cœurs ; même durée
        // au 1er et au 2ᵉ appel -> le coût est CPU, pas disque). Le `db-stats` par défaut, celui qu'un
        // exploitant lance pour décider d'un reclaim, reste INSTANTANÉ (de l'ordre de la seconde, mesuré
        // au même moment). On ne rend pas une commande d'exploitation lente par
        // surprise. Pour SUIVRE la ventilation sans la relancer à la main : le tick lent de
        // `ventilation_serie` l'écrit dans `metric` -> `metric plume_db_poste_bytes by poste`.
        if args.iter().any(|a| a == "--par-objet") {
            match db_ventilation::ventiler(&conn, page_size, page_count, freelist) {
                Ok(v) => print!("{v}"),
                // Un échec est DIT, jamais avalé : sans ventilation, l'exploitant doit savoir qu'il
                // n'a PAS la mesure, au lieu de croire qu'il n'y a rien à voir.
                Err(e) => eprintln!("  ventilation INDISPONIBLE : {e}"),
            }
        } else {
            println!("  (ventilation par objet : relancer avec --par-objet — parcourt TOUTES les pages, comptez une");
            println!("   vingtaine de secondes par Gio sous SQLCipher (ordre de grandeur de conception). Pour la SUIVRE sans relever à la");
            println!("   main : `metric plume_db_poste_bytes by poste | timechart span=1d avg(value)`)");
        }
        return;
    }
    // `P10.33-v` — LE CONTRÔLE D'INTÉGRITÉ, sur la base de la configuration ou sur un chemin donné.
    // Le corps vit dans `integrity_check` (verdict pur, exerçable sans processus) ; ici : les arguments,
    // la clé que le démon appliquerait, la ligne JSON sur stdout, le code de sortie. Trois sorties,
    // comme `verify-control` : 0 = sain, 1 = corrompu, 2 = REFUS DE CONCLURE ; `db_key()` peut sortir
    // en 78 avant tout examen (PLUME_DB_KEY_FILE posé mais illisible, fail-closed).
    if args.get(1).map(String::as_str) == Some("integrity-check") {
        let arguments = match integrity_check::analyser_les_arguments(&integrity_check::arguments_a_analyser(&args)) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(integrity_check::CODE_REFUS);
            }
        };
        let chemin = match arguments.chemin {
            Some(c) => c,
            None => cfg(&load_config(), "PLUME_DB", "/var/lib/plume/db/plume.db"),
        };
        let cle = db_key();
        let verdict = integrity_check::verifier(&chemin, arguments.mode, cle.as_deref());
        println!("{}", verdict.rapport);
        std::process::exit(verdict.code);
    }
    // LA RÉINDEXATION BORNÉE, à côté d'`integrity-check` : le corps vit dans `reindexation` (jugement d'avant, classe des
    // lignes, relecture au schéma, un REINDEX par transaction, jugement d'après) ; ici : les arguments, la clé que le
    // démon appliquerait, la ligne JSON sur stdout, le code de sortie. `db_key()` peut sortir en 78 avant tout examen.
    if args.get(1).map(String::as_str) == Some("reindex") {
        let arguments = match reindexation::analyser_les_arguments(&reindexation::arguments_a_analyser(&args)) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(reindexation::CODE_REFUS);
            }
        };
        let chemin = match arguments.chemin.clone() {
            Some(c) => c,
            None => cfg(&load_config(), "PLUME_DB", "/var/lib/plume/db/plume.db"),
        };
        let cle = db_key();
        let rapport = reindexation::reindexer(&chemin, &arguments, cle.as_deref());
        println!("{}", rapport.ligne);
        std::process::exit(rapport.code);
    }
    // ─────────────────────────────────────────────────────────────────────────────────────────────
    // ON N'ARRIVE ICI QUE SI AUCUNE SOUS-COMMANDE N'A RÉCLAMÉ L'ARGUMENT.
    //
    // CE QUI ÉTAIT CASSÉ (mesuré le 2026-08-02 sur le binaire release) : tout argument non reconnu
    // TOMBAIT dans le lancement du serveur. `plume-daemon --help` ne paniquait pas — il MIGRAIT LA
    // BASE, imprimait un JETON D'INSTALLATION à usage unique et se mettait à écouter sur :7000 ; il a
    // fallu le TUER (rc=124 sous `timeout 8`). Idem pour `--version`, `help`, et — c'est le cas qui
    // coûte — une sous-commande MAL ORTHOGRAPHIÉE : `plume-daemon bakcup` dans un timer de
    // maintenance ne sauvegarde rien et laisse un SECOND serveur vivant sur la machine.
    //
    // LA GARDE EST DÉRIVÉE, PAS ÉNUMÉRÉE : chaque bloc de sous-commande ci-dessus `return`/`exit`.
    // Atteindre cette ligne avec un `argv[1]` signifie donc, PAR CONSTRUCTION, qu'aucune branche ne
    // l'a reconnu — c'est le COMPLÉMENT calculé par le flot de contrôle. Une 18ᵉ sous-commande
    // ajoutée demain est couverte sans que personne ne pense à cette ligne. `SUBCOMMANDS` ne sert
    // qu'à AFFICHER l'aide (et un test la maintient alignée sur le dispatch).
    //
    // Le serveur, lui, se lance SANS aucun argument — c'est ce que font `systemd/plume-daemon.service`
    // (`ExecStart=/usr/local/bin/plume-daemon`) et l'`ENTRYPOINT ["plume-daemon"]` du Dockerfile ;
    // `plume-respond.service` passe `respond`, qui est une sous-commande. Aucun appelant de
    // production ne passe autre chose : la garde ne peut pas casser un déploiement existant.
    // ─────────────────────────────────────────────────────────────────────────────────────────────
    // Aucun argument est une VALEUR (« le serveur »), pas l'absence d'un argument : le dispatch le lit
    // comme tel, pour que la branche « rien » ne soit pas une branche muette.
    let premier_argument = args.get(1).map(String::as_str).unwrap_or(ARGUMENT_ABSENT_LE_SERVEUR);
    if premier_argument != ARGUMENT_ABSENT_LE_SERVEUR {
        let arg = premier_argument;
        if matches!(arg, "-h" | "--help" | "help") {
            print!("{}", usage());
            return;
        }
        if matches!(arg, "-V" | "--version" | "version") {
            println!("plume-daemon {} (schéma {CODE_SCHEMA_MAX})", env!("CARGO_PKG_VERSION"));
            return;
        }
        // Une sous-commande RÉELLE mais absente de CE build (feature désactivée) : le dire, plutôt
        // que « argument inconnu ». On n'arrive ici que si sa branche `cfg` n'a pas été compilée.
        if SUBCOMMANDS_COLD.iter().any(|(n, _)| *n == arg) {
            eprintln!(
                "plume-daemon: « {arg} » n'existe que dans un binaire compilé avec \
                 `--features cold_tier` — celui-ci ne l'est pas. AUCUN serveur n'a été lancé."
            );
            std::process::exit(2);
        }
        eprint!("plume-daemon: argument inconnu « {arg} » — AUCUN serveur n'a été lancé.\n\n{}", usage());
        std::process::exit(2);
    }
    // `P10.7-r` (suite, décision de l'exploitant du 2026-11-03) — LE SERVEUR NE DÉMARRE PAS SUR UNE ANCRE
    // AMBIGUË : épingle illisible, clés antérieures sans épingle ou entrée refusée (`ledger::ancre_epinglee`).
    // EX_CONFIG, comme tout réglage cassé (`cfg_secret`) : l'exploitant croirait sinon l'ancre armée.
    // Ce qui demande la base n'est PAS jugé ici, c'est `verify` qui le juge : l'empreinte de chaque clé
    // antérieure recalculée sur ses checkpoints et comparée sur ses 32 octets (discordante -> 1, nommée), et le
    // dernier checkpoint admis sous la clé épinglée (sinon 2, `ANCRE SANS PRÉSENT`).
    if let Err(refus) = ledger::ancre_epinglee(&load_config()) {
        eprintln!("[FATAL] {refus} — refus de démarrer (fail-closed)");
        std::process::exit(78);
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run());
}

// INSTRUMENT DE MESURE MÉMOIRE DE LA SUITE — `cfg(test)` STRICT : `cargo build` ne pose pas
// `cfg(test)`, donc ni cet allocateur ni ce compteur n'existent dans le binaire de production
// (mode 0 byte-identique). Il remplace la lecture du RSS PROCESSUS, qui n'est pas mesurable
// depuis un test parallèle — cf. l'en-tête de `tas_du_fil.rs`.
#[cfg(test)]
mod tas_du_fil;
#[cfg(test)]
#[global_allocator]
static ALLOCATEUR_DE_TEST: tas_du_fil::AllocateurQuiCompte = tas_du_fil::AllocateurQuiCompte;

#[cfg(test)]
mod tests;
