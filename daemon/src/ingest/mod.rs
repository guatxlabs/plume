//! Couche d'ingestion (data-plane). Sous-modules extraits de main.rs (refactor split #25 —
//! byte-identique). `store` = SPI de stockage enfichable.
//!
//! CE QUE L'ACCUSÉ DE RÉCEPTION DE CE MODULE ATTESTE — ET CE QU'IL N'ATTESTE PAS (`S31`, temps 2).
//!
//! LE CRITÈRE, PARCE QU'UNE LISTE DE NOMS SE PÉRIME. Une surface de RÉCEPTION POUSSÉE est une route de
//! ce module telle que (1) l'émetteur est EXTERNE et détient la donnée, (2) le démon la PERSISTE pour
//! son propre compte, et (3) la réponse HTTP est le SEUL signal dont l'émetteur dispose pour décider
//! d'oublier sa copie. Sortent par ce critère : `/services/collector/health` (ne persiste rien),
//! `/api/mail/body` (LIT, et n'est sur ce sous-routeur que pour hériter du plafond de corps), les
//! connecteurs en PULL (le démon TIRE), et `/api/actions/result` (l'émetteur ne tient aucune copie à
//! effacer — `collectors/respond.sh` poste et n'en garde rien).
//!
//! DÉRIVÉES DE CE CRITÈRE ET MESURÉES SUR L'ARBRE LE 2026-08-29 : DIX gestionnaires sur ONZE chemins de
//! route (`hec_event_post` en sert deux), en DEUX régimes de durabilité, pas un.
//!
//!   * SEPT écrivent le SPOOL puis répondent : `ingest_post`, `ingest_minio_post`,
//!     `ingest_journal_post`, `hec_event_post`, `otlp_traces_post`, `firehose_ingest_post`,
//!     `pubsub_ingest_post`. **CE RÉGIME EST FERMÉ (temps 2).** Les sept ne partageaient aucune
//!     fonction — sept copies du même bloc de dix lignes ; ils passent désormais TOUS par
//!     `spool::publier`, qui prend deux barrières (`fsync` du fichier AVANT le renommage, `fsync` du
//!     répertoire APRÈS) sur le pool bloquant, avant que l'accusé ne parte. Le pourquoi de chaque
//!     geste, la mesure qui le paie et ses limites sont dans le bandeau de `ingest/spool.rs`.
//!   * TROIS écrivent la BASE dans une transaction : `metrics_prom`, `metrics_write`, `loki_push`.
//!     **CE RÉGIME RESTE OUVERT, ET CE N'EST PAS LE MÊME PROBLÈME.** La fenêtre y est plus étroite — le
//!     COMMIT survit à la mort du PROCESSUS — mais elle existe : les bases sont ouvertes en
//!     `journal_mode=WAL` + `synchronous=NORMAL`, régime dans lequel un COMMIT n'attend aucune
//!     barrière. Trois faits MESURÉS le 2026-08-30 disent pourquoi il ne se ferme pas du même geste :
//!     (1) le coût est d'un autre ordre — un COMMIT d'une ligne passe de 0,081 ms à 4,154 ms en
//!     `synchronous=FULL` (×51, btrfs, base WAL) ; (2) le pragma est de CONNEXION, et le writer est
//!     PARTAGÉ par toutes les écritures du tenant (règles, jetons, audit, rollups) — l'armer au niveau
//!     de la connexion facturerait cette barrière à des écritures qui n'ont rien demandé ; (3) l'armer
//!     par TRANSACTION serait possible (le verrou du writer est tenu pendant `with_write`), mais ces
//!     trois gestionnaires écrivent la base SUR LE FIL DE L'EXÉCUTEUR — y poser 4 ms de barrière
//!     bloquerait ce fil, exactement ce que le déport du spool a évité. Les rendre durables commence
//!     donc par DÉPORTER `with_write`, c'est-à-dire un remaniement de tous les chemins d'écriture, pas
//!     une correction d'ingestion.
//!
//! CE QU'UN 2XX ATTESTE DÉSORMAIS, SURFACE PAR SURFACE.
//!   * Les SEPT surfaces de spool : le corps est écrit, synchronisé, publié sous son nom définitif, et
//!     ce nom est lui-même synchronisé — AVANT que l'accusé ne parte. Un expéditeur peut effacer sa
//!     copie sur ce 2xx. Réserve honnête : ce qui est prouvé est l'APPEL des deux barrières et leur
//!     succès, pas la survie à une coupure d'alimentation réelle (cf. `ingest/spool.rs`).
//!   * Les TROIS surfaces de base : le 2xx atteste que la transaction a été VALIDÉE, donc qu'elle
//!     survit à la mort du processus — pas à celle de la machine. (`P10.26-s` : vrai depuis que le
//!     `BEGIN` et le `COMMIT` de leur lot sont jugés — mesuré avant, un `BEGIN` ignoré faisait entrer le
//!     lot dans la transaction pendante d'un autre geste et le 2xx la validait avec lui.)
//!
//! CE QUI EST ÉCRIT, ET OÙ. QUATRE accusés ont un CORPS qui appartient à plume et portent le champ
//! `durable`. Il n'est plus une constante : il est la valeur RENDUE par la publication.
//!   * `/api/ingest`, `/api/ingest/journal`, `/api/ingest/minio` -> `true` (temps 2), et il retombe
//!     tout seul à `false` si la barrière est désarmée (`PLUME_INGEST_FSYNC=0`) ou refusée par le noyau
//!     après le renommage. Témoin : `l_accuse_d_ingestion_ne_promet_la_durabilite_que_lorsqu_il_l_a_obtenue`.
//!   * `/api/metrics/prom` -> reste `false`, parce que son régime, lui, n'est pas fermé. Cette
//!     asymétrie EST le résultat : le drapeau distingue ce qui est acquis de ce qui ne l'est pas.
//!   Les SIX autres accusés ont une forme dictée par un contrat ÉTRANGER (Splunk HEC, OTLP, AWS
//!   Firehose, GCP Pub/Sub, Loki push, Prometheus remote_write) — y ajouter un champ serait modifier le
//!   protocole d'un tiers, et deux d'entre eux répondent `204` sans aucun corps. Pour les QUATRE
//!   d'entre elles qui sont des surfaces de spool, le témoin d'exploitation est
//!   `plume_spool_barriere_fichier_total` / `_repertoire_total` / `_echec_total` dans `/metrics` : un
//!   2xx qui cesserait d'être adossé à une barrière s'y voit. MESURÉ avant de toucher un corps le
//!   2026-08-29 : les deux expéditeurs livrés avec le produit décident sur le STATUT seul
//!   (`collectors/ship.sh` supprime sur `202`, `classify_status` dans `agent/src/ship.rs` acquitte sur
//!   `200..=299`), et aucun test n'épingle ces corps.
//!
//! `S31` RESTE OUVERTE sur son second régime. La perte y reste un DÉFAUT ; elle est DITE — par un
//! `durable: false` qui, désormais, se distingue d'un `durable: true` voisin.
use crate::*;
use crate::handlers::transaction_validee::{dire_la_transaction_non_ouverte, ouvrir_sa_transaction, valider_la_transaction};

pub(crate) mod store;
pub(crate) use store::*;
// `S31` (temps 2) — LE POINT DE PUBLICATION DU SPOOL, PARTAGÉ PAR LES SEPT SURFACES. Extraction PURE des
// sept copies du même bloc, plus les deux barrières de durabilité et le déport sur le pool bloquant.
// Pas de ré-export glob : les appelants nomment `spool::publier` — un accusé de réception qui promet
// la durabilité doit dire d'où la promesse vient.
pub(crate) mod spool;
// Tier WARM DuckDB (#15) — FEATURE-GATED, OFF par défaut : absent du build SMB (mode 0 byte-identique,
// pas de link `duckdb`). Monte la SPI backend-neutre `guatx_core::store::EventStore` (preuve #18 Ph1).
#[cfg(feature = "duckdb")]
pub(crate) mod duckdb_store;
// Tier COLD/scale ClickHouse (#18) — FEATURE-GATED, OFF par défaut : absent du build SMB (mode 0
// byte-identique, pas de link `clickhouse`/`serde`). Monte la SPI backend-neutre `EventStore` (preuve #18 Ph2).
#[cfg(feature = "clickhouse")]
pub(crate) mod clickhouse_store;
// Tier COLD/scale DISTRIBUÉ (#70, HA multi-nœud) — SCAFFOLD INERTE derrière la sous-feature
// `clickhouse-ha` (qui active `clickhouse`). ABSENT du build par défaut ET du build `--features
// clickhouse` (#18) : fondations typées (topologie, DDL Distributed/Replicated injection-safe,
// coordination Keeper, ingest stateless, hot→cold) SANS cluster vivant, NON câblé au runtime -> mode 0
// byte-identique. Aucun ré-export glob : le scaffold n'a pas d'appelant (on évite un ré-export mort).
#[cfg(feature = "clickhouse-ha")]
pub(crate) mod clickhouse_ha;
pub(crate) mod obs;
pub(crate) use obs::*;
pub(crate) mod minio;
pub(crate) use minio::*;
pub(crate) mod hec;
pub(crate) use hec::*;
// OTLP (#41) — récepteur OpenTelemetry TRACES (OTLP/HTTP JSON). Additif, GATE par `PLUME_OTLP_TRACES`
// (défaut OFF -> handler 404) -> mode 0 byte-identique tant qu'aucune trace ne circule.
pub(crate) mod otlp;
pub(crate) use otlp::*;
// P-HEC — récepteur PUSH AWS Kinesis Firehose (CloudTrail/GuardDuty) : POST /api/ingest/firehose. Additif,
// s'auto-authentifie par clé de livraison (X-Amz-Firehose-Access-Key -> firehose_token_lookup) HORS auth_guard.
// INERTE tant qu'aucune source push n'est provisionnée -> mode 0 byte-identique.
pub(crate) mod firehose;
pub(crate) use firehose::*;
// P-HEC — récepteur PUSH GCP Pub/Sub (Cloud Audit Logs) : POST /api/ingest/pubsub?token=… . SIBLING du
// récepteur Firehose : s'auto-authentifie par clé de livraison en query (-> pubsub_token_lookup) HORS auth_guard.
pub(crate) mod pubsub;
pub(crate) use pubsub::*;
// #57 — normalisation CIM des télémétries de sécurité endpoint (BYO-agent : Wazuh SCA/vuln/FIM/syscollector).
// Additif, GATE PAR SOURCE (défaut `wazuh`) -> mode 0 byte-identique tant qu'aucun event endpoint ne circule.
pub(crate) mod endpoint;
pub(crate) use endpoint::*;
// #40 item 2 — federated search / search-without-ingest : DESIGN NOTE + couture (STUB, cf. fichier).
// Additif, non appelé sur le data-plane -> mode 0 inchangé. Accès via `federated::` (pas de glob : la
// couture n'a pas encore d'appelant, on évite un ré-export mort).
pub(crate) mod federated;

// ---------------------------------------------------------------------------------------------------
// Journal + ingest (data-plane) : parsing journald (extract_src_ip/journal_user/journal_action),
// ingestion NDJSON (ingest_journal/ingest_journal_lines), batch d'events génériques
// (ingest_events_batch), endpoint HTTP (ingest_journal_post) et boucle de fond spool->DB (ingest_once).
// Extrait de main.rs (refactor split #25 — byte-identique).
// ---------------------------------------------------------------------------------------------------
/// Ingestion des entrées journald brutes (.ndjson, 1 objet/ligne) -> table `event`.
/// La transformation est faite ici (Rust) plutôt qu'en shell+jq.
/// Extrait une IP source d'un message type « ... from 1.2.3.4 port 22 » (auth/SSH).
fn extract_src_ip(msg: &str) -> Option<String> {
    let i = msg.find(" from ")?;
    let raw = msg[i + 6..].split_whitespace().next()?;
    // sshd journalise l'IP sous plusieurs habillages : nue (`1.2.3.4`), entre crochets avec port
    // (`[203.0.113.132]:36630`, IPv4 comme IPv6), ou en CIDR (`1.2.3.4/32`, lignes srclimit). On
    // dénude l'IP : crochets -> intérieur (jette `:port`), sinon on tronque au `/` (CIDR). On NE
    // découpe PAS sur `:` hors crochets (un IPv6 nu `2001:db8:...` doit rester entier).
    let tok = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        raw.split('/').next().unwrap_or(raw)
    };
    let ipish = tok.len() >= 3
        && tok.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
        && tok.chars().any(|c| c == '.' || c == ':');
    ipish.then(|| tok.to_string())
}

/// ING-1 : renvoie `None` si le fichier est ILLISIBLE (transitoire -> laissé au spool, rejoué au prochain
/// tick, CALQUE de la voie events `.json` qui `continue`), `Some(Ok(n))` = batch committé (l'appelant
/// supprime), `Some(Err(Annule(n)))` = INSERT/COMMIT échoué + ROLLBACK (l'appelant met en QUARANTAINE au lieu de
/// supprimer -> aucune perte silencieuse d'events journald/auth sous pression disque), `Some(Err(NonPris))` =
/// transaction non ouverte (`P10.26-s`) : le lot est LAISSÉ au spool, comme un fichier illisible.
fn ingest_journal(db: &Arc<Mutex<Connection>>, db_path: &str, path: &std::path::Path, forced_host: Option<&str>) -> Option<Result<usize, LotNonEcrit>> {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return None,
    };
    let conn = db.lock();
    Some(ingest_journal_lines(&conn, db_path, &content, forced_host))
}

/// Cœur d'ingestion journald (NDJSON brut, 1 objet/ligne) -> table `event`. Réutilisé par le
/// spool local (.ndjson du central) ET par l'endpoint HTTP /api/ingest/journal (agents distants :
/// le parsing reste côté daemon, sans jq côté agent). Renvoie le nombre de lignes traitées.
/// Utilisateur visé d'une ligne sshd/sudo ("… for <u> from", "Invalid user <u> from", "<u> : TTY=").
fn journal_user(msg: &str) -> Option<String> {
    // sudo/su : la ligne journald est REMBOURRÉE à gauche (`  ubuntu : PWD=… ; USER=root ; COMMAND=…`)
    // -> l'ancre `^` et le `\S+` initial échouaient. On découpe sur le 1er ` : ` (espace-colon-espace,
    // absent des lignes pam `pam_unix(sudo:session): …` car le `:` n'y est pas entouré d'espaces) et on
    // garde le préfixe s'il est un identifiant simple (= l'invocateur). Couvre `: PWD=` ET `: TTY=`.
    if let Some(p) = msg.find(" : ") {
        let u = msg[..p].trim();
        if !u.is_empty() && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            return Some(u.to_string());
        }
    }
    // sshd : `… for [invalid user ]<u> from <ip>` (Accepted/Postponed/Starting session)
    if let Some(fp) = msg.find(" for ") {
        let after = &msg[fp + 5..];
        let rest = after.strip_prefix("invalid user ").unwrap_or(after);
        if let Some(fr) = rest.find(" from ") {
            let u = rest[..fr].trim();
            if !u.is_empty() { return Some(u.to_string()); }
        }
    }
    // `Invalid user <u> from <ip>` (ligne d'auth, I majuscule)
    if let Some(p) = msg.find("Invalid user ") {
        if let Some(u) = msg[p + 13..].split_whitespace().next() { if !u.is_empty() { return Some(u.to_string()); } }
    }
    // preauth (i minuscule, SANS `from` avant l'IP) : `Disconnected from invalid user <u> <ip> …` /
    // `Connection closed by invalid user <u> <ip> …` -> le spray T1110 (admin/postgres/root) était perdu.
    if let Some(p) = msg.find("invalid user ") {
        if let Some(u) = msg[p + 13..].split_whitespace().next() { if !u.is_empty() { return Some(u.to_string()); } }
    }
    // `Disconnected from user <u> <ip>` (déconnexion d'une session authentifiée)
    if let Some(p) = msg.find("from user ") {
        if let Some(u) = msg[p + 10..].split_whitespace().next() { if !u.is_empty() { return Some(u.to_string()); } }
    }
    // pam : `session opened/closed for user <u>(uid=…)` -> compte ciblé
    if let Some(p) = msg.find("for user ") {
        if let Some(tok) = msg[p + 9..].split_whitespace().next() {
            let u = tok.split('(').next().unwrap_or(tok);
            if !u.is_empty() { return Some(u.to_string()); }
        }
    }
    // su : `(to <cible>) <invocateur> on <tty>` -> l'INVOCATEUR (qui a lancé le su)
    if let Some(p) = msg.find("(to ") {
        if let Some(cp) = msg[p..].find(") ") {
            if let Some(u) = msg[p + cp + 2..].split_whitespace().next() { if !u.is_empty() { return Some(u.to_string()); } }
        }
    }
    None
}
/// Action normalisée (quoi) d'une ligne auth -> champ groupable.
fn journal_action(msg: &str) -> Option<&'static str> {
    let m = msg.to_ascii_lowercase();
    if m.contains("accepted ") { Some("success") }
    else if m.contains("failed password") || m.contains("authentication failure") || m.contains("failed publickey")
         // échecs sudo/su -> `action=failure` (étaient invisibles : aucune des branches ne matchait, la
         // ligne d'échec porte un COMMAND= et tombait à tort dans la branche "sudo").
         || m.contains("not in sudoers") || m.contains("incorrect password") || m.contains("user not allowed")
         || m.contains("command not allowed") || m.contains("a password is required") || m.contains("a terminal is required") { Some("failure") }
    else if m.contains("invalid user") { Some("failure") }
    else if m.contains("command=") { Some("sudo") }
    else if m.contains("session opened") { Some("session_open") }
    else if m.contains("session closed") { Some("session_close") }
    else { None }
}

/// TAMPON DE VERSION CIM PAR EVENT (Reorg Wave 2) — pose `fields.cim = CIM_VERSION` sur CHAQUE event
/// à l'ingest, pour rendre la DÉRIVE DE CONTRAT DÉTECTABLE AU REPOS : une ligne SANS la clé a été écrite
/// AVANT ce tampon (lue « pré-tampon », convention inconnue) ; une valeur ANCIENNE (< `CIM_VERSION`) signale
/// un contrat périmé sur des données figées. Requêtable en GXQL (`json_extract(fields,'$.cim')`).
///
/// LOWEST-BLAST-RADIUS choisi : un champ du sac `fields` déjà sérialisé, PAS une colonne — aucune migration
/// de schéma, aucun changement d'`EventRow`/`EVENT_INSERT_SQL` (donc aucune parité de store à re-prouver).
/// Le sac `fields` est DÉJÀ parsé/re-sérialisé plusieurs fois sur le chemin chaud (parsers/extract/ti-match),
/// donc ce round-trip serde n'ajoute pas de coût d'ordre nouveau.
///
/// ADDITIF / idempotent / fail-safe : n'ÉCRASE jamais une clé `cim` déjà posée (un connecteur/parser pourrait
/// la fournir) ; un sac absent/vide devient `{"cim":"<ver>"}` ; un JSON non-objet imprévu est renvoyé
/// INCHANGÉ (jamais une perte de donnée). Le tampon NE participe PAS au `dedup` (explicite ou NULL, jamais
/// calculé depuis `fields`) -> l'idempotence `INSERT OR IGNORE` est préservée.
pub(crate) fn cim_stamp(fields: Option<String>) -> Option<String> {
    use serde_json::{Map, Value};
    let ver = guatx_core::cim::CIM_VERSION;
    // Sac absent / vide / trivial -> objet à une seule clé (chemin sans allocation JSON de parse).
    let trivial = matches!(fields.as_deref().map(str::trim), None | Some("") | Some("{}") | Some("null"));
    if trivial {
        return Some(format!(r#"{{"cim":"{ver}"}}"#));
    }
    let s = fields.as_deref().unwrap(); // non-trivial ci-dessus
    match serde_json::from_str::<Map<String, Value>>(s) {
        Ok(mut m) => {
            m.entry("cim".to_string()).or_insert_with(|| Value::String(ver.to_string()));
            Some(Value::Object(m).to_string())
        }
        // JSON non-objet imprévu : ne JAMAIS perdre la donnée -> renvoyer tel quel (reste « pré-tampon »).
        Err(_) => fields,
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
//  CATÉGORIE HORS TAXONOMIE À L'INGEST — DÉCISION : ON N'EN REJETTE AUCUNE, ON LA REND VISIBLE.
// ───────────────────────────────────────────────────────────────────────────────────────────────
//  ÉTAT MESURÉ AVANT (2026-07-28, `ingest_events_batch_env`) : la `category` DÉCLARÉE par un
//  collecteur n'était confrontée à `CIM_CATEGORIES` NULLE PART sur le chemin d'ingest — pas même un
//  `warn`. Les seuls garde-fous existants sont en AMONT et ailleurs : chargement d'un parseur
//  d'overlay (`overlays.rs`, warn), création d'un data-model (`handlers/datamodels.rs`, refus) et
//  mapping HEC (`ingest/hec.rs`, ne mappe PAS une valeur hors contrat). C'est très exactement ce
//  trou qui a laissé les deux collecteurs Windows écrire `category='process'` pendant des mois sans
//  qu'aucune ligne de journal ne le dise.
//
//  POURQUOI PAS UN REFUS. Le CIM est un contrat de PARSE/MAP/ENRICH, jamais un DROP (invariant écrit
//  dans le cœur, `cim_category_ok`, et dans le bandeau CIM de main.rs). Refuser une catégorie
//  inconnue ferait jeter au SOC les événements d'un collecteur tiers mal réglé — au moment PRÉCIS
//  où l'opérateur en a le plus besoin, et sans qu'il puisse les rejouer. Un SOC bruyant se corrige ;
//  un SOC qui jette silencieusement ne se rattrape pas. La réduction de collecte a déjà son chemin
//  EXPLICITE et audité (whitelists #10, audit sev 3) — ce n'est pas au CIM de la décider.
//
//  CE QUI CHANGE : la ligne est stockée À L'IDENTIQUE, et la PREMIÈRE occurrence de chaque couple
//  (source, category) hors taxonomie est JOURNALISÉE en nommant le collecteur fautif et la version de
//  contrat. Une seule ligne par couple et par vie du process : un collecteur déréglé qui pousse un
//  million d'événements produit UNE ligne, pas un million (un warn qui noie le journal n'avertit
//  personne). Mémo BORNÉ par la cardinalité (source × category) d'un parc, pas par le débit.
// ═══════════════════════════════════════════════════════════════════════════════════════════════

/// BORNE DU MÉMO. `source` ET `category` viennent de l'ÉVÉNEMENT : ce sont des chaînes choisies par
/// l'ÉMETTEUR. Un mémo non borné serait donc un levier de croissance illimitée (mémoire ET journal)
/// pour un token d'agent compromis. 256 couples DISTINCTS hors taxonomie est déjà 1 à 2 ordres de
/// grandeur au-dessus d'un parc réel (la taxonomie compte 40 catégories) ; au plafond on cesse de
/// mémoriser ET de signaler. L'INGEST, lui, reste strictement inchangé — on ne jette toujours rien.
pub(crate) const CIM_NONCANON_MEMO_MAX: usize = 256;

/// Première fois qu'on voit ce couple (source, category) hors `CIM_CATEGORIES` ? Seam PUR et testable
/// (le mémo est l'état, le journal est l'effet). N'est appelée que sur le chemin DÉJÀ non canonique.
/// Verrou empoisonné -> `false` (aucun signal), jamais une panique sur le chemin d'ingest.
pub(crate) fn cim_note_noncanonical(source: &str, category: &str) -> bool {
    static SEEN: std::sync::OnceLock<std::sync::RwLock<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    let seen = SEEN.get_or_init(Default::default);
    let key = format!("{source}\u{1}{category}");
    // Cas répété (le plus fréquent) et cas « plafond atteint » : un verrou en LECTURE, aucune écriture.
    if seen.read().map(|s| s.contains(&key) || s.len() >= CIM_NONCANON_MEMO_MAX).unwrap_or(true) {
        return false;
    }
    match seen.write() {
        // Re-test SOUS le verrou d'écriture (une course a pu insérer/atteindre le plafond entre-temps).
        Ok(mut s) if s.len() < CIM_NONCANON_MEMO_MAX => s.insert(key),
        _ => false,
    }
}

/// AVERTIT (une fois par couple) sur l'état d'une `category` RÉSOLUE. NE REJETTE JAMAIS — l'appelant
/// continue et stocke la ligne inchangée.
///
/// LES TROIS ÉTATS SONT TRAITÉS, PAS DEUX. La version précédente sortait sur `category.is_empty()`
/// AVANT tout contrôle, au motif que « le dparser tranchera côté serveur ». MESURÉ le 2026-08-02 :
/// quatre événements à catégorie vide à la forme exacte de l'agent livré -> 4 stockés, 0 ligne de
/// journal ; et AUCUN des 5 parseurs déclaratifs livrés ne cible les sources de l'agent. Le cas le
/// plus fréquent était donc le seul totalement silencieux. `match` exhaustif : un état ajouté demain
/// ne compile pas tant qu'il n'est pas traité ici.
fn cim_warn_sur_etat(source: &str, cat: &CategorieIngeree) {
    match cat.etat() {
        EtatCategorie::Canonique => {}
        EtatCategorie::HorsTaxonomie => {
            // `valeur()` est l'accès NON consommant : le message peut lire la catégorie sans
            // s'arroger le droit de l'écrire (seul `stockee()`, qui consomme, sert le point d'écriture).
            if cim_note_noncanonical(source, cat.valeur()) {
                eprintln!(
                    "[cim] WARN collecteur '{source}' : category='{}' hors taxonomie CIM v{} — \
                     événement ACCEPTÉ et stocké tel quel (le CIM ne jette jamais), mais AUCUNE règle \
                     `category=…` canonique ne le verra. Corrigez le collecteur ou déclarez un parseur de \
                     mapping (cf. docs/CIM.md). Signalé UNE fois par couple (source, category).",
                    cat.valeur(),
                    guatx_core::cim::CIM_VERSION
                );
            }
        }
        EtatCategorie::Absente => {
            // Mémo partagé avec le cas hors-taxonomie : même borne, même « une fois par couple ». La
            // catégorie vide ne peut pas entrer en collision avec une catégorie réelle (aucune n'est vide).
            if cim_note_noncanonical(source, "") {
                eprintln!(
                    "[cim] WARN collecteur '{source}' : AUCUNE catégorie (`category` vide) — événement \
                     ACCEPTÉ et stocké tel quel, mais il est invisible à TOUTE règle `category=…`, \
                     définitivement : rien ne le classera plus tard (aucun parseur déclaratif ne cible \
                     cette source). Déclarez la catégorie dans le collecteur, ou un parseur de mapping \
                     (cf. docs/CIM.md §5.1bis). Compte au repos : `search category=\"\" | stats count by \
                     source`. Signalé UNE fois par source."
                );
            }
        }
    }
}

/// CE QU'IL EST ADVENU D'UN LOT QUI N'A PAS ÉTÉ ÉCRIT — deux issues, et le spool ne les traite pas pareil.
///
/// `P10.26-s` — AVANT, le `BEGIN` du lot était ignoré. MESURÉ le 2026-09-24 (transaction d'un autre geste laissée
/// pendante sur l'écrivain, relecture à froid sur une connexion neuve) : les événements du lot entraient dans la
/// transaction étrangère, et le `COMMIT` du lot la VALIDAIT — voie journald, voie événements, `loki_push` ; un
/// `INSERT` refusé, lui, l'ANNULAIT par le `ROLLBACK` du lot. Le type sépare désormais le lot que la base n'a pas
/// PRIS de celui qu'elle a ANNULÉ, parce que l'acquittement du spool en dépend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LotNonEcrit {
    /// La transaction du lot ne s'est pas ouverte (verrou tenu, transaction étrangère pendante) : RIEN n'a été tenté,
    /// rien n'est écrit, validé ni annulé. Le lot est intact : le spool le LAISSE en place et le passage suivant le
    /// reprend (ni perdu, ni doublé) ; un récepteur HTTP rend 503 et l'émetteur réémet.
    NonPris,
    /// ING-1 — une écriture ou le `COMMIT` a été refusé après `n` événements traités : ROLLBACK de la transaction du
    /// lot. Le refus tient au LOT (ou à la base) : le spool le met en QUARANTAINE, rejouable.
    Annule(usize),
}

/// `P10.34-g` — LA TRANSACTION D'UN LOT EST ANNULÉE À TOUT ABANDON, PANIC COMPRIS. Les deux cœurs d'ingestion
/// (`ingest_journal_lines`, `ingest_events_batch_env`) n'écrivaient leur `ROLLBACK` qu'aux chemins `Err` : un panic entre
/// le `BEGIN` et la fin (parseur, processeur, enrichissement) laissait l'écrivain PARTAGÉ dans la transaction du lot, et
/// toute écriture suivante échouait à son propre `BEGIN` (« cannot start a transaction within a transaction »). Seuls
/// les connecteurs le rattrapaient (`P10.34-f`, point de capture) ; le spool (`catch_unwind` par fichier) et les
/// récepteurs HTTP (`CatchPanicLayer`) n'annulent rien. Ce garde est posé APRÈS le `BEGIN` réussi (un `BEGIN` refusé
/// reste `NonPris`, rien n'est ouvert), et son `Drop` annule tant qu'il n'est pas consommé par `valider` : un `return`
/// anticipé et le déroulage d'un panic passent par lui. Local au module : `Txn` (main.rs) ouvre lui-même par un `BEGIN`
/// nu, alors qu'ici le refus doit rester dit et compté par `ouvrir_sa_transaction`. Les deux lots des récepteurs de
/// métriques (`metrics_prom`, `metrics_write`, ingest/obs.rs) le posent aussi : ce sont les quatre voies d'ingestion
/// qui ouvrent leur propre transaction de lot (le lot Loki passe par `ingest_events_batch_env`).
struct TransactionDuLot<'c> {
    conn: &'c Connection,
    armee: bool,
}

impl<'c> TransactionDuLot<'c> {
    /// Le garde d'une transaction que `ouvrir_sa_transaction` vient d'ouvrir.
    fn ouverte(conn: &'c Connection) -> Self {
        TransactionDuLot { conn, armee: true }
    }

    /// Le `COMMIT` du lot, jugé par `valider_la_transaction` (qui annule elle-même sur un refus) : le garde est
    /// consommé, son `Drop` n'annule plus rien.
    fn valider(mut self) -> rusqlite::Result<()> {
        self.armee = false;
        valider_la_transaction(self.conn)
    }
}

impl Drop for TransactionDuLot<'_> {
    fn drop(&mut self) {
        if self.armee {
            // Après un refus, l'échec du ROLLBACK n'est pas une information : `is_autocommit()` se relit ensuite.
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

/// ING-1 : `Ok(n)` = n lignes traitées et COMMITTÉES ; `Err(Annule(n))` = ROLLBACK atomique après un INSERT (ou le
/// COMMIT) échoué -> l'appelant (`ingest_journal`) remonte le signal pour QUARANTAINER le fichier (rejouable)
/// au lieu de le supprimer ; `Err(NonPris)` = transaction non ouverte, rien d'écrit (`P10.26-s`). Mirroir STRICT de
/// `ingest_events_batch` (voie `.json`), pour que la voie journald
/// NE PERDE PLUS silencieusement des events auth (sshd/sudo/su) sur une écriture DB en échec (disque plein,
/// base verrouillée). Succès : sémantique/lignes stockées INCHANGÉES (parité mode 0).
pub(crate) fn ingest_journal_lines(conn: &Connection, db_path: &str, content: &str, forced_host: Option<&str>) -> Result<usize, LotNonEcrit> {
    // Un `BEGIN` refusé par le support est compté au composant `store` (un verrou ne l'est pas) ; la ligne reste celle
    // d'`ouvrir_sa_transaction`, qui ne classe rien.
    if let Err(refus) = ouvrir_sa_transaction(conn, "ingest", "lot journald") {
        crate::sqlite_plafond::journaliser_si_erreur_du_support(&refus);
        return Err(LotNonEcrit::NonPris);
    }
    // `P10.34-g` — à partir d'ici, tout abandon (refus, `return`, panic) annule la transaction du lot.
    let lot = TransactionDuLot::ouverte(conn);
    let mut n = 0usize;
    let mut batch_min = i64::MAX;   // plus vieux ts du batch -> plancher de rattrapage host_rollup (buffer journald tardif)
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let j: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let ts = j
            .get("__REALTIME_TIMESTAMP")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse::<i64>().ok())
            .map(|us| us / 1_000_000)
            .unwrap_or_else(now);
        if ts < batch_min { batch_min = ts; }
        // M1 : `_COMM` (nom de commande journald) est de la donnée agent -> namespace `plume-*` réservé.
        let source = ext_ingest_source(j.get("_COMM").and_then(|x| x.as_str()).unwrap_or("journal"));
        let msg = match j.get("MESSAGE") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(a)) => format!("<binaire {} octets>", a.len()),
            _ => String::new(),
        };
        let pri = j.get("PRIORITY").and_then(|x| x.as_str()).and_then(|s| s.parse::<i64>().ok()).unwrap_or(6);
        let ml = msg.to_lowercase();
        let severity = if ml.contains("fail") || ml.contains("invalid") || ml.contains("error") || ml.contains("denied") {
            3
        } else if pri <= 3 {
            3
        } else if pri == 4 {
            2
        } else {
            0
        };
        let dedup = j.get("__CURSOR").and_then(|x| x.as_str()).map(|c| c.to_string());
        let fields = json!({
            "pid": j.get("_PID").and_then(|x| x.as_str()),
            "uid": j.get("_UID").and_then(|x| x.as_str()),
            "unit": j.get("_SYSTEMD_UNIT").and_then(|x| x.as_str()),
            "user": journal_user(&msg),       // qui (compte visé sshd/sudo) -> groupable
            "action": journal_action(&msg),   // outcome normalisé CIM (success/failure/sudo/session_*)
        })
        .to_string();
        let fields = parsers_apply(db_path, &source, &msg, Some(fields)).unwrap_or_default();   // registre de parsers de CE db_path (enrichit, sans écraser ; input Some -> sortie Some)
        // M2 : host forcé (agent lié au token) ÉCRASE `_HOSTNAME` -> un agent ne peut pas usurper un autre hôte.
        let host = match forced_host {
            Some(fh) => Some(fh.to_string()),
            None => j.get("_HOSTNAME").and_then(|x| x.as_str()).map(|s| s.to_string()),
        };
        // src_ip de colonne : `… from <ip>` direct, SINON promotion depuis les fields parsés (src_ip/rhost) —
        // ALIGNE ce chemin sur celui des events (cf. fields_ip plus bas). Sans ça les IP des lignes preauth
        // (`… invalid user <u> <ip>`, sans `from` avant l'IP) et srclimit (`new <ip>/32`) restaient nulles.
        let src_ip = extract_src_ip(&msg).or_else(|| fields_ip(&Some(fields.clone())));
        // MATCH-ON-INGEST THREAT-INTEL (#23) : même confrontation que la voie events génériques, sur la
        // src_ip d'auth + les fields parsés. Cache O(1) ; vide en mode 0 -> `fields` INCHANGÉ (byte-identique).
        let (fields, ti_hit) = ti_match_event_ex(db_path, src_ip.as_deref(), None, None, Some(fields));
        let fields = fields.unwrap_or_default();
        // COUTURE STORE (data-plane) : INSERT event via le store. `category='auth'` (littéral legacy),
        // dst_ip/url/engagement_id/origin/env_id omis à l'origine -> DEFAULT de colonne (== EventRow ci-dessous)
        // -> ligne stockée BYTE-IDENTIQUE.
        // ING-1 FAIL-SAFE : sur erreur d'INSERT mid-batch (base verrouillée, disque plein…) -> ROLLBACK
        // ATOMIQUE + `Err(n)` remonté (le daemon NE tombe PAS) -> l'appelant met le fichier en QUARANTAINE
        // (rejouable) au lieu de le supprimer -> aucune perte silencieuse (CALQUE de `ingest_events_batch`).
        // `P4.12-b` — la voie journald passait à côté des processeurs alors que l'en-tête de `processors.rs`
        // affirmait le contraire (mesuré le 2026-09-10) : DROP, MASK, ROUTE, SAMPLE et RENAME s'y appliquent
        // désormais comme sur la voie générique, et la ligne écrite sans adresse source y est comptée aussi.
        let mut row = EventRow {
            ts,
            source,
            category: "auth".into(),
            severity,
            message: msg,
            host,
            src_ip,
            dst_ip: None,
            url: None,
            dedup,
            // TAMPON DE VERSION CIM (Reorg Wave 2) : même tampon `fields.cim` que la voie events génériques,
            // pour que la voie journald (auth) soit AUSSI datable au repos.
            fields: cim_stamp(Some(fields)),
            engagement_id: String::new(),
            origin: String::new(),
            env_id: None,
        };
        if let ProcVerdict::Drop = processors_apply(db_path, &mut row) {
            n += 1;
            continue;
        }
        if row.src_ip.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {
            crate::metrics::compter_un_evenement_sans_adresse_source(&row.source, &row.category, row.fields.as_deref());
        }
        if let Err(e) = store().insert_event(conn, &row) {
            // Une erreur du SUPPORT (entrée-sortie, corruption — dont l'index plein-texte illisible, rendu en
            // `SQLITE_CORRUPT_VTAB` —, disque plein) est comptée au compte du composant `store` de la santé, par la
            // classification existante ; une base occupée ou une contrainte ne l'est pas. La ligne porte le code étendu.
            crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
            eprintln!("[ingest] journal INSERT échoué -> ROLLBACK du batch ({db_path}) : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
            return Err(LotNonEcrit::Annule(n)); // `P10.34-g` : le `Drop` du garde annule la transaction du lot
        }
        // Rien en production ; sous `cfg(test)`, le crochet d'un témoin (un panic après une écriture du lot, `P10.34-g`).
        #[cfg(test)]
        crate::handlers::transaction_validee::point_de_course(&format!("lot-journald:{db_path}"));
        // COMPOSITION RBA (#24) : un match threat-intel CONTRIBUE du risque à son entité (dans la MÊME
        // transaction que l'event -> atomique/cohérent). INERTE en mode 0 (aucun IOC -> ti_hit None).
        if let Some(h) = &ti_hit { ti_risk_contribution(conn, h, ts, "prod"); }
        n += 1;
    }
    // Plancher de rattrapage host_rollup (buffer journald tardif d'un agent offline) — cf. note_host_backfill_floor.
    if batch_min != i64::MAX { note_host_backfill_floor(conn, batch_min); }
    // ING-1 : le COMMIT peut échouer (I/O au flush WAL sous disque plein) -> ROLLBACK + `Err` (quarantaine)
    // au lieu d'avaler l'erreur et de supprimer un fichier dont les events n'ont PAS été durcis.
    // `P10.34-g` : jugé par `valider_la_transaction`, qui annule sur un refus (et le dit si l'écrivain reste bloqué).
    // Le refus est classé ici (`valider_la_transaction` ne classe rien) : une erreur du support (dont une E/S refusée à
    // l'écriture du COMMIT) est comptée au composant `store`, une contrainte différée ne l'est pas. La ligne a la forme
    // de celle de la voie des événements, avec le code étendu.
    if let Err(e) = lot.valider() {
        crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
        eprintln!("[ingest] journal COMMIT refusé -> lot annulé ({db_path}) : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
        return Err(LotNonEcrit::Annule(n));
    }
    // #51 DAY-2 OPS : compteur monotone d'events ingérés (voie journald NDJSON), cf. plume_ingest_events_total.
    crate::INGEST_EVENTS_TOTAL.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
    Ok(n)
}

/// Cœur d'ingestion des events génériques (`kind=events`, spool `.json`) -> table `event`, en UNE
/// transaction par batch/fichier (BEGIN IMMEDIATE/COMMIT, CALQUE de `ingest_journal_lines`). AVANT : un
/// `INSERT OR IGNORE` autonome par event = une transaction SQLCipher/event (pire cas du surcoût de
/// chiffrement) ; ICI une seule transaction pour tout le fichier -> ×3-10 débit. Sémantique STRICTEMENT
/// préservée : `INSERT OR IGNORE` (dédup sur `dedup UNIQUE`), `ext:plume-*` (M1, source assainie tôt),
/// host forcé (M2), extracteur générique + promotions src_ip/dst_ip/url, colonne `origin` par défaut
/// (ingéré, non 'daemon'). La transaction reste sur LA connexion tenant fournie par l'appelant (résolue
/// per-fichier par `resolve_ingest_target`) -> JAMAIS inter-tenant. Fail-safe : sur erreur mid-batch
/// (base verrouillée, disque plein…) -> `ROLLBACK` ATOMIQUE + log, le daemon NE tombe PAS ; `Err(Annule(n))`
/// signale à l'appelant de mettre le fichier en quarantaine (rejouable, aucune perte silencieuse).
/// Renvoie `Ok(n)` = events traités et committés (avant dédup), `Err(Annule(n))` = rollback après n tentatives, ou
/// `Err(NonPris)` = transaction non ouverte, rien d'écrit (`P10.26-s`, cf. `LotNonEcrit`).
pub(crate) fn ingest_events_batch(
    conn: &Connection,
    db_path: &str,
    events: &[Value],
    default_ts: i64,
    host: Option<&str>,
    forced_host: Option<&str>,
) -> Result<usize, LotNonEcrit> {
    // Délègue à la variante env-aware avec `env_id=None` (-> le store lie 'prod' comme avant). Renvoie le
    // compte TRAITÉ (parité STRICTE avec l'historique : mêmes valeurs de retour pour tous les appelants/tests).
    ingest_events_batch_env(conn, db_path, events, default_ts, host, forced_host, None).map(|(processed, _)| processed)
}

/// Variante env-aware du cœur d'ingestion (ci-dessus). ADDITIVE : `ingest_events_batch` délègue ici avec
/// `env_id=None` -> ligne stockée BYTE-IDENTIQUE (`env_id: None` == le DEFAULT 'prod' du store) et
/// `ti_risk_contribution` sur 'prod' — parité mode-0 totale. Un CONNECTEUR (pull vendeur) passe son `env_id`
/// PAR-CONNECTEUR : l'event enrichi (parsers + extracteur générique + MATCH-ON-INGEST threat-intel ->
/// ti_match/threat_intel + composition RBA) atterrit dans le bon environnement du tenant, avec la MÊME
/// sémantique de ligne (ts/host/source/category/severity/fields/dedup) qu'un event ingéré nativement.
/// Renvoie `Ok((traités, insérés))` : `traités` = events parcourus (== retour historique) ; `insérés` =
/// lignes RÉELLEMENT écrites (INSERT OR IGNORE : les doublons dédupliqués comptent 0) -> `last_count`
/// dédup-aware pour le connecteur. `Err(Annule(n))` = ROLLBACK atomique après n events (quarantaine côté appelant) ;
/// `Err(NonPris)` = la transaction du lot ne s'est pas ouverte, rien d'écrit (`P10.26-s`, cf. `LotNonEcrit`).
pub(crate) fn ingest_events_batch_env(
    conn: &Connection,
    db_path: &str,
    events: &[Value],
    default_ts: i64,
    host: Option<&str>,
    forced_host: Option<&str>,
    env_id: Option<&str>,
) -> Result<(usize, usize), LotNonEcrit> {
    // Même règle que le `BEGIN` du lot journald. Ce site sert aussi le lot Loki (`loki_push`, ingest/obs.rs).
    if let Err(refus) = ouvrir_sa_transaction(conn, "ingest", "lot d'événements") {
        crate::sqlite_plafond::journaliser_si_erreur_du_support(&refus);
        return Err(LotNonEcrit::NonPris);
    }
    // `P10.34-g` — à partir d'ici, tout abandon (refus, `return`, panic) annule la transaction du lot.
    let lot = TransactionDuLot::ouverte(conn);
    let mut n = 0usize;
    let mut inserted = 0usize;
    let mut batch_min = i64::MAX;   // plus vieux ts du batch -> plancher de rattrapage host_rollup (arrivées tardives)
    for ev in events {
        let ets = ev.get("ts").and_then(|x| x.as_i64()).unwrap_or(default_ts);
        if ets < batch_min { batch_min = ets; }
        // M1 : réserve le namespace de contrôle `plume-*` (renommé `ext:plume-*` s'il est usurpé par
        // l'ingest). Appliqué TÔT -> parsers/extracteur/INSERT voient la source assainie (cohérence).
        let source = ext_ingest_source(ev.get("source").and_then(|x| x.as_str()).unwrap_or("agent"));
        let sev = ev.get("severity").and_then(|x| x.as_i64()).unwrap_or(0);
        let cat = ev.get("category").and_then(|x| x.as_str()).unwrap_or("");
        let m = ev.get("message").and_then(|x| x.as_str()).unwrap_or("");
        // M2 : le host forcé (agent lié) ÉCRASE le host de l'event ; sinon host event -> host fichier.
        let ehost = match forced_host {
            Some(fh) => Some(fh),
            None => ev.get("host").and_then(|x| x.as_str()).or(host),
        };
        let edd = ev.get("dedup").and_then(|x| x.as_str());
        let efields = ev.get("fields").filter(|f| !f.is_null()).map(|f| f.to_string()); // JSON structure (ex: mail: account/folder/msgid)
        let efields = parsers_apply(db_path, &source, m, efields);   // registre de parsers de CE db_path : enrichit toute source à l'ingestion
        // EXTRACTEUR GÉNÉRIQUE (PARSER PHASE 1) : opt-in par source (PLUME_GENERIC_EXTRACT), kv/
        // logfmt/json -> fields, AVANT la promotion src_ip/dst_ip ci-dessous (pour qu'une IP
        // extraite soit promue). MERGE sans écrasement (collecteur > parser > générique).
        let efields = match extract_generic(&source, m, efields.as_deref().unwrap_or("{}")) {
            Some(f) => Some(f),
            None => efields,
        };
        // PARSEUR DÉCLARATIF (DSL CIM, Slice #7 pièce 2) : mappe `source` -> champs CIM (category/severity +
        // fields src_ip/dst_ip/url/action) SANS rebuild Rust, APRÈS parsers_apply/extract_generic (mêmes
        // fields en entrée) et AVANT la promotion src_ip/dst_ip/url ci-dessous (une IP mappée est promue en
        // colonne). ADDITIF/MODE 0 : si AUCUN dparser n'est déclaré ou ne cible cette source -> (efields
        // inchangé, None, None) -> ligne stockée BYTE-IDENTIQUE. ENRICH/MAP only, jamais un drop.
        let (efields, dpar_cat, dpar_sev) = dparsers_apply(db_path, &source, m, efields);
        // NORMALISEUR ENDPOINT (#57, BYO-agent) : reconnaît le schéma d'alerte Wazuh (SCA/vuln/FIM/
        // syscollector) et mappe ses familles endpoint-sécurité vers le CIM (posture/vuln/integrity/
        // inventory + fields.*), APRÈS le DSL déclaratif (un dparser client GAGNE) et AVANT la promotion
        // src_ip/dst_ip. ADDITIF/MODE 0 : gate par source (`PLUME_ENDPOINT_NORMALIZE`, défaut `wazuh`) ->
        // hors source endpoint = (efields inchangé, None, None) = ligne BYTE-IDENTIQUE (aucun parse JSON).
        // ENRICH-only : fields fusionnés sans écraser ; category/severity = OVERRIDE CANDIDAT (dparser prioritaire).
        let (efields, ep_cat, ep_sev) = endpoint_normalize(&source, m, efields);
        let dpar_cat = dpar_cat.or(ep_cat);   // dparser (config.d client) prioritaire, sinon preset built-in Wazuh
        let dpar_sev = dpar_sev.or(ep_sev);
        // src_ip / dst_ip : du collecteur, sinon promus depuis les fields PARSÉS (champs explicitement
        // source/dest -> jamais d'inversion de sens). crowdsec/sshd-penalise -> src_ip ; conntrack -> les deux.
        // F6 : valeurs fournies par le collecteur (colonnes). src_ip/dst_ip gardent une chaîne vide (pas de
        // filtre `!is_empty` — comportement historique) ; url filtre "" (fallback promotion si vide).
        let ev_ip: Option<String> = ev.get("src_ip").and_then(|x| x.as_str()).map(|s| s.to_string());
        let ev_dst: Option<String> = ev.get("dst_ip").and_then(|x| x.as_str()).map(|s| s.to_string());
        let ev_url: Option<String> = ev.get("url").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
        // F6 : quand au moins une colonne manque, parse `efields` UNE SEULE FOIS pour promouvoir les trois
        // (au lieu de 3 parses via fields_ip/dst/url). Précédence/fallback IDENTIQUES -> valeurs promues
        // BYTE-IDENTIQUES ; `.or(...)` ne retient une valeur promue que si la colonne collecteur est None,
        // exactement comme les `.or_else(...)` d'origine (un parse promu inutilisé est simplement ignoré).
        let (pip, pdst, purl) = if ev_ip.is_none() || ev_dst.is_none() || ev_url.is_none() {
            fields_promote_src_dst_url(&efields)
        } else {
            (None, None, None)
        };
        let eip: Option<String> = ev_ip.or(pip);
        let edst: Option<String> = ev_dst.or(pdst);
        // url de colonne : du collecteur, sinon promue depuis les fields parsés (ex. parser cloudflare).
        let eurl: Option<String> = ev_url.or(purl);
        // MATCH-ON-INGEST THREAT-INTEL (#23) : confronte les valeurs indicatrices (src_ip/dst_ip/url +
        // domain/hashes dans fields) au magasin d'IOC via le CACHE mémoire (O(1), jamais un SELECT/event).
        // ENRICH-NOT-SUPPRESS : sur hit -> ajoute fields.threat_intel + fields.ti_match=1 ; sinon fields
        // INCHANGÉS. INVARIANT mode 0 : cache vide (aucun IOC) -> renvoie efields tel quel -> BYTE-IDENTIQUE.
        let (efields, ti_hit) = ti_match_event_ex(db_path, eip.as_deref(), edst.as_deref(), eurl.as_deref(), efields);
        // TAG ENGAGEMENT (v75) : hors mode engagement OU sans engagement actif, `engagement_tag_for_ip` renvoie
        // "" en un SEUL test de drapeau atomique / index scope VIDE -> ZÉRO travail chaud -> l'INSERT écrit
        // engagement_id='' (= le DEFAULT de la colonne) -> LIGNE STOCKÉE BYTE-IDENTIQUE à aujourd'hui. En mode
        // engagement avec un engagement actif, un `eip` dans le scope reçoit son engagement_id (tag row-level,
        // comme env_id) -> route l'AFFICHAGE (vue Engagement) ; NE modifie JAMAIS détection/collecte (invariant).
        let eng_id: String = engagement_tag_for_ip(db_path, eip.as_deref());
        // PROVENANCE NON-FORGEABLE des auto-reports de config (chantier whitelists→webui — anti-empoisonnement
        // du panneau anti-angle-mort). Un event `category='config'` sert de VÉRITÉ TERRAIN au panneau
        // Suppressions ; or `source`/`fields`/`type` sont DÉCLARÉS par l'appelant (forgeable via /api/ingest).
        // SEULS `origin` (colonne SERVEUR — jamais lue de l'event) et `host` (forcé au token, M2) sont
        // non-forgeables. On tamponne donc l'origine de CHAQUE report de config :
        //   forced_host présent (token AGENT lié) -> origin='agent'      (ATTESTÉ : host = hôte lié au token)
        //   forced_host absent  (token central / non lié) -> origin='unverified' (host AUTO-DÉCLARÉ, non attesté)
        // Le panneau surface report_host+age+attested (+ hôtes contestés) -> un report FORGÉ ne peut plus se
        // faire passer SILENCIEUSEMENT pour la config réelle (il ressort unverified / hôte incohérent / périmé),
        // sans jamais devenir pilotable (invariants a/b : visibilité seule, contrôle à la frontière hôte). Tout
        // autre event garde origin='' (DEFAULT) -> LIGNE BYTE-IDENTIQUE à aujourd'hui (parité mode-0).
        let origin: &str = if cat == "config" {
            if forced_host.is_some() { "agent" } else { "unverified" }
        } else {
            ""
        };
        // CATÉGORIE : UNE SEULE RÉSOLUTION, ET ELLE CONNAÎT LES TROIS ÉTATS (`CategorieIngeree`,
        // ingest/store.rs). L'ENRICH-only est PRÉSERVÉ à l'identique (le repli parseur ne sert que si
        // l'émetteur n'a rien déclaré) -> valeur stockée BYTE-IDENTIQUE. Ce qui change : la catégorie
        // VIDE n'est plus le seul état silencieux du contrôle de taxonomie.
        let categorie = CategorieIngeree::resoudre(cat, dpar_cat.as_deref());
        cim_warn_sur_etat(&source, &categorie);
        // COUTURE STORE (data-plane, chemin CHAUD) : INSERT event via le store. `env_id` omis à l'origine
        // (-> DEFAULT 'prod') est reproduit par `env_id: None` (le store lie 'prod'). Ligne BYTE-IDENTIQUE.
        let mut row = EventRow {
            ts: ets,
            source,
            // category/severity : ENRICH-only — parité avec le contrat `fields` (collecteur
            // prioritaire). Un dparser NE remplit category/severity QUE si le collecteur ne les a PAS déjà
            // déclarées (category vide / severity au défaut 0). Une catégorie DÉCLARÉE par le collecteur GAGNE
            // -> pas de re-catégorisation SILENCIEUSE hors du scope de détection (ex. un parseur `source:"*"`
            // ne peut plus réécrire la category `malware`/`ids` d'un FortiGate). Sinon = byte-identique.
            // NB : le calcul `origin` ci-dessus lit le `cat` D'ORIGINE (provenance des auto-reports `config`
            // inchangée — un dparser enrichit, il ne re-tamponne pas).
            category: categorie.stockee(),
            severity: if sev == 0 { dpar_sev.unwrap_or(sev) } else { sev },
            message: m.to_string(),
            host: ehost.map(|s| s.to_string()),
            src_ip: eip,
            dst_ip: edst,
            url: eurl,
            dedup: edd.map(|s| s.to_string()),
            // TAMPON DE VERSION CIM (Reorg Wave 2) : pose `fields.cim = CIM_VERSION` -> dérive détectable au
            // repos. Additif/idempotent (cf. cim_stamp) ; appliqué AVANT processors_apply pour qu'une règle de
            // masquage/route puisse quand même agir sur la ligne finale.
            fields: cim_stamp(efields),
            engagement_id: eng_id,
            origin: origin.to_string(),
            // env_id : `None` (appelants historiques) -> le store lie 'prod' == ligne BYTE-IDENTIQUE. Un
            // connecteur passe son env_id PAR-CONNECTEUR (routage environnement, comme le chemin direct).
            env_id: env_id.map(|s| s.to_string()),
        };
        // P5.7-b — RECLASSEMENT D'UN DÉPÔT D'UNITÉ CORROBORÉ PAR UNE MISE À JOUR DU PRODUIT. Le SOC écrit
        // dans le répertoire d'unités qu'il surveille à chaque déploiement ; une alerte par déploiement
        // apprend à l'exploitant à ne plus lire ce capteur. On ne pose PAS d'exemption par nom (elle
        // fabriquerait l'angle mort qu'un attaquant occupe en nommant son unité comme le produit) : on
        // exige le CONTENU d'une unité livrée par CE build ET un déploiement daté récent. La ligne n'est
        // jamais droppée — elle descend en `SEVERITE_RECLASSEE` et GAGNE `reclasse` + `severite_origine`.
        // Court-circuit sur la source AVANT tout verrou : un event non-`integrity` ne paie rien.
        if row.source == SOURCE_INTEGRITE {
            reclasser_depot_dunite_corrobore(&mut row, fait_de_deploiement(db_path));
        }
        // PROCESSEUR D'INGEST (#40) : filtre/masque/route/échantillonne l'event NORMALISÉ AVANT indexation.
        // MODE 0 : aucune règle sur ce db_path -> `processors_apply` renvoie Keep en un read()+get() (ligne
        // stockée BYTE-IDENTIQUE). DROP (ou SAMPLE-out) -> event NON indexé mais COMPTÉ (dropped-by-policy,
        // visible en UI) : on l'a TRAITÉ (n += 1, parité du retour) sans l'écrire et sans contribution RBA
        // (aucun event stocké). FAIL-SAFE : une règle invalide est déjà skippée au reload -> jamais un drop
        // silencieux par bug. MASK/ROUTE ont muté `row` en place.
        if let ProcVerdict::Drop = processors_apply(db_path, &mut row) {
            n += 1;
            continue;
        }
        // `P4.12-b` — la ligne ÉCRITE sans adresse source est comptée par source, après les processeurs
        // (un RENAME qui vient de remplir la colonne ne compte pas) : c'est ce que les règles par entité verront.
        // Ce qui ne peut pas porter d'adresse par nature (santé, configuration, exécution locale…) n'est pas
        // compté : la liste est `metrics::EVENEMENTS_SANS_ADRESSE_PAR_NATURE`, la même pour la voie journald.
        if row.src_ip.as_deref().map(|s| s.trim().is_empty()).unwrap_or(true) {
            crate::metrics::compter_un_evenement_sans_adresse_source(&row.source, &row.category, row.fields.as_deref());
        }
        match store().insert_event(conn, &row) {
            // INSERT OR IGNORE : `c` = 1 si la ligne est écrite, 0 si dédupliquée -> `inserted` = lignes neuves.
            Ok(c) => inserted += c,
            Err(e) => {
                // FAIL-SAFE : erreur mid-batch -> ROLLBACK ATOMIQUE du fichier + log ; le daemon NE tombe
                // PAS. L'appelant met le fichier en quarantaine (rejouable, aucune perte silencieuse).
                // Erreur du support comptée au composant `store` de la santé (même règle que la voie journald) ;
                // la ligne porte le code étendu.
                crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                eprintln!("[ingest] events INSERT échoué -> ROLLBACK du batch ({db_path}) : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                return Err(LotNonEcrit::Annule(n)); // `P10.34-g` : le `Drop` du garde annule la transaction du lot
            }
        }
        // Rien en production ; sous `cfg(test)`, le crochet d'un témoin (un panic après une écriture du lot, `P10.34-g`).
        #[cfg(test)]
        crate::handlers::transaction_validee::point_de_course(&format!("lot-d-evenements:{db_path}"));
        // COMPOSITION RBA (#24) : un match threat-intel CONTRIBUE du risque à son entité (MÊME transaction
        // que l'event). INERTE en mode 0 (aucun IOC -> ti_hit None) -> aucun risk_event -> byte-identique.
        // env : `env_id` du connecteur (ou 'prod' par défaut historique) -> RBA scopé au bon environnement.
        if let Some(h) = &ti_hit { ti_risk_contribution(conn, h, ets, env_id.unwrap_or("prod")); }
        n += 1;
    }
    // Plancher de rattrapage host_rollup : si un event du batch est ANTÉRIEUR au watermark host_rollup (agent
    // offline qui rejoue), on l'enregistre pour que rollup_hosts folde [floor, wm) une fois (sinon il serait
    // perdu). NO-OP quand tout est courant (ts>=wm). DANS la transaction du batch -> cohérent avec un rollback.
    if batch_min != i64::MAX { note_host_backfill_floor(conn, batch_min); }
    // `P10.26-s` — le `COMMIT` du lot est JUGÉ : refusé, la transaction est annulée (c'est la sienne) et le lot l'est
    // avec, rien n'est compté comme ingéré. Il était ignoré, et `Ok` partait quoi que la base ait fait.
    // Le refus est classé ici, comme un `INSERT` refusé (`valider_la_transaction` ne classe rien) ; la ligne d'après
    // reste celle d'avant, à l'octet.
    if let Err(e) = lot.valider() {
        crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
        eprintln!("[ingest] events COMMIT refusé -> lot annulé ({db_path}) : {e}");
        return Err(LotNonEcrit::Annule(n));
    }
    // #51 DAY-2 OPS : compteur monotone d'events ingérés (self-métrique `plume_ingest_events_total`) — voie
    // batch générique `kind=events` (spool .json + HEC/MinIO normalisés). La voie journald NDJSON compte à
    // part (ingest_journal_lines). Une seule addition par batch (Relaxed, ~1 ns) -> mode 0 identique.
    crate::INGEST_EVENTS_TOTAL.fetch_add(inserted as u64, std::sync::atomic::Ordering::Relaxed);
    Ok((n, inserted))
}

/// L'ENVELOPPE DE SPOOL `kind=events`, CONSTRUITE EN DÉPLAÇANT SON LOT (`P6.9-c`, 2026-08-30).
///
/// CE QU'ELLE FERME. Les CINQ surfaces qui DÉCODENT un lot avant de le publier (OTLP traces, HEC,
/// audit MinIO, Firehose, Pub/Sub) construisaient chacune leur enveloppe par la macro de sérialisation
/// de `serde_json`. Le bras de repli de cette macro emprunte son opérande et le rend par `to_value`
/// (`serde_json` 1.0.150, `src/macros.rs`) : l'arbre du lot est RECOPIÉ EN PROFONDEUR, et l'original —
/// emprunté, donc jamais consommé — reste vivant à côté de sa copie. Deux exemplaires, pas un.
///
/// POURQUOI L'INSTANT COMPTE PLUS QUE LA TAILLE. La recopie tombait là où l'empreinte de la requête
/// est à son maximum : ni le corps décompressé ni l'arbre décodé ne sont libérés à ce point. MESURÉ le
/// 2026-08-30 par une sonde de compilation temporaire qui LIT le corps décompressé, l'arbre décodé et
/// l'enveloppe APRÈS le point de suspension de la publication : elle compile, donc les trois sont
/// encore vivants là-bas — a fortiori à la construction, qui est plus tôt. Le second exemplaire
/// s'AJOUTAIT donc au pic au lieu de le remplacer.
///
/// CE QUE CETTE FONCTION GARANTIT, ET PAR QUELLE PROPRIÉTÉ.
///   * `Value::Array(events)` DÉPLACE le lot : aucune allocation n'est refaite. MESURÉ le 2026-08-30
///     par IDENTITÉ D'ADRESSE — l'adresse du premier octet d'une chaîne du lot est la MÊME avant et
///     dans l'enveloppe ; par la macro elle diffère, et elle ne peut pas coïncider par accident
///     puisque l'original est toujours alloué. Témoin :
///     `l_enveloppe_deplace_son_lot_et_rend_les_memes_octets`.
///   * L'enveloppe POSSÈDE le lot, et la valeur temporaire qui la porte meurt à la fin de
///     l'instruction de sérialisation : le lot est donc RENDU dès les octets produits, avant que la
///     publication ne soit attendue. C'est la seconde moitié du gain, et elle découle de la
///     POSSESSION, pas d'un `drop` explicite qu'on pourrait effacer sans que rien ne rougisse.
///   * La SORTIE est inchangée octet pour octet, et c'est STRUCTUREL : la caractéristique
///     `preserve_order` est absente du verrou (`serde_json` n'y tire pas `indexmap`), donc une `Map`
///     est un `BTreeMap` et l'ordre d'insertion ne se voit pas dans le rendu.
///
/// CE QUE ÇA VAUT, MESURÉ (poste de développement, 2026-08-30, allocateur comptant les octets VIFS, corps OTLP
/// synthétique) : le gain du DÉPLACEMENT vaut EXACTEMENT la taille du lot, et sa PART de l'empreinte
/// au point de publication dépend de la forme du corps — 8,2 % (40 spans × 40 attributs), 12,0 %
/// (400 × 12), 25,3 % (400 × 1). La restitution du lot après sérialisation double ces parts (16,5 % /
/// 24,1 % / 50,7 %) sans toucher au pic instantané. C'est la PROPRIÉTÉ qui se transporte, pas ces
/// nombres : la part est d'autant plus grande que l'arbre décodé retenu à côté est PETIT devant le lot.
///
/// `env_id` vaut `None` pour les surfaces qui n'en portent pas (OTLP, HEC, MinIO) et `Some` pour celles
/// dont la clé de livraison est liée à un connecteur (Firehose, Pub/Sub) ; il est déplacé lui aussi. La
/// garde `check_an_ingestion_envelope_never_copies_its_batch.py` refuse qu'une surface de spool
/// reconstruise une enveloppe qui recopie son lot.
pub(crate) fn enveloppe_events(events: Vec<Value>, env_id: Option<String>) -> Value {
    let mut enveloppe = serde_json::Map::new();
    enveloppe.insert("ts".to_string(), Value::from(now()));
    enveloppe.insert("host".to_string(), Value::String(host_self()));
    enveloppe.insert("kind".to_string(), Value::String("events".to_string()));
    if let Some(id) = env_id {
        enveloppe.insert("env_id".to_string(), Value::String(id));
    }
    // LE GESTE : le lot est DÉPLACÉ dans l'enveloppe. Rien n'est ré-alloué, et il n'en reste pas de
    // second exemplaire à côté — l'appelant ne peut plus le lire, c'est le compilateur qui le dit.
    enveloppe.insert("events".to_string(), Value::Array(events));
    Value::Object(enveloppe)
}

/// La forme que les cinq surfaces appellent : construire PUIS sérialiser, en une instruction. La valeur
/// temporaire qui porte l'enveloppe meurt à la fin de cette instruction, donc le lot est RENDU dès les
/// octets produits — avant que la publication et ses barrières ne soient attendues. C'est une propriété
/// de POSSESSION, pas un `drop` explicite qu'on pourrait effacer sans que rien ne rougisse.
pub(crate) fn enveloppe_events_serialisee(events: Vec<Value>, env_id: Option<String>) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&enveloppe_events(events, env_id))
}

/// Agent (token) : ingestion du journald brut (NDJSON) shippé depuis un hôte distant (sshd/sudo/su...).
/// `ship.sh` POSTe ici les fichiers `.ndjson` (que le loop `*.json` n'expédiait pas -> trou de collecte).
/// Écrit dans le spool (atomique) -> ingéré par la boucle de fond (comme `ingest_post`). NE fait PAS
/// le travail DB sur le worker tokio : sinon une rafale de .ndjson sature le runtime -> serveur muet.
pub(crate) async fn ingest_journal_post(State(st): State<AppState>, Extension(au): Extension<AuthUser>, body: String) -> Response {
    if body.trim().is_empty() {
        return StatusCode::NO_CONTENT.into_response();
    }
    // L1 — GARDE DISQUE (avant écriture spool) : 503 explicite en pré-saturation, l'agent réémet ses NDJSON.
    // La taille du corps est déjà bornée par la couche `limite_corps` du sous-routeur d'ingestion
    // (`PLUME_INGEST_MAX_BODY_MB`, défaut 8 Mio) -> cardinalité par-fichier bornée.
    if let Some(resp) = ingest_disk_guard(&st) {
        return resp;
    }
    let n = INGEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mk = spool_tenant_marker(&st, &au); // R8 : tenant du token encodé dans le nom -> routé à la relecture
    let hk = spool_host_marker(&au); // M2 : host LIÉ au token agent -> écrase event.host à la relecture (anti-forge)
    let tmp = format!("{}/.jrnl-{}-{}.tmp", st.spool, now(), n);
    let dst = format!("{}/jrnl-{}-{}{}{}.ndjson", st.spool, now(), n, mk, hk);
    // `S31` (temps 2) — publication DÉPORTÉE + deux barrières AVANT le 202. `durable` est DÉRIVÉ de ce
    // que la publication a obtenu ; le régime et ses limites sont écrits une seule fois, dans le
    // bandeau de ce module.
    match crate::ingest::spool::publier(tmp, dst, body.into_bytes(), st.ingest_fsync).await {
        Err(_) => server_err("écriture spool échouée"),
        Ok(p) => (StatusCode::ACCEPTED, Json(json!({ "queued": true, "durable": p.durable }))).into_response(),
    }
}

/// ING-4 : âge minimal (s) d'un `.tmp` spool orphelin avant balayage au démarrage. SÛRETÉ : n'efface JAMAIS
/// un `.tmp` récent (un récepteur push peut être en train de l'écrire/le renommer). Aligné sur le seuil du
/// balayage de backup (`BACKUP_ORPHAN_MAX_AGE_SECS`).
pub(crate) const INGEST_TMP_ORPHAN_MAX_AGE_SECS: u64 = 3600; // 1 h

/// ING-4 — BALAYAGE DE DÉMARRAGE des `.tmp` spool ORPHELINS. Un récepteur push écrit `.<prefix>-<ts>-<n>.tmp`
/// puis `rename`. Si l'écriture/le rename ÉCHOUE (crash, disque plein), le `.tmp` subsiste et `ingest_once`
/// l'IGNORE (dotfile) -> fuite permanente (pire sous pression disque). Ce balayage (calqué sur
/// `backup::sweep_orphan_temps`) efface les `.tmp` dont la mtime dépasse `max_age`. GARDE-FOUS : (1) filtre
/// STRICT `.` initial + suffixe `.tmp` -> ne touche JAMAIS un fichier spool publié (`.json`/`.ndjson`) ni le
/// sous-dossier `quarantine` ; (2) seuil d'âge -> épargne un `.tmp` d'un POST concurrent en vol. Renvoie le
/// nombre de fichiers effacés (observabilité + assertion de test).
/// REND UN `Balayage` (`P4.1-r`, même forme que `backup::sweep_orphan_temps`) : effacés, mais aussi le
/// répertoire ou les entrées que le balayage n'a pas su lire — un `.tmp` qu'on ne sait pas juger reste.
pub(crate) fn sweep_orphan_ingest_tmps(spool: &str, max_age: std::time::Duration) -> crate::backup::Balayage {
    let now = std::time::SystemTime::now();
    let mut b = crate::backup::Balayage::default();
    let rd = match std::fs::read_dir(spool) {
        Ok(r) => r,
        Err(_) => return crate::backup::Balayage::repertoire_illisible(),
    };
    for ent in rd {
        let ent = match ent {
            Ok(e) => e,
            Err(_) => {
                b.illisibles += 1;
                continue;
            }
        };
        let name = ent.file_name();
        let name = name.to_string_lossy();
        // convention des récepteurs push : `.<prefix>-<ts>-<n>.tmp` (dotfile temporaire pré-rename).
        if !(name.starts_with('.') && name.ends_with(".tmp")) { continue; }
        let meta = match ent.metadata() {
            Ok(m) => m,
            Err(_) => {
                b.illisibles += 1;
                continue;
            }
        };
        if !meta.is_file() { continue; }
        // trop récente -> ÉPARGNE (ne jamais clobber un `.tmp` d'un POST concurrent en vol) ; mtime
        // ILLISIBLE -> épargné aussi, mais COMPTÉ.
        match meta.modified().ok().and_then(|m| now.duration_since(m).ok()) {
            Some(age) if age >= max_age => {}
            Some(_) => continue,
            None => {
                b.illisibles += 1;
                continue;
            }
        }
        if std::fs::remove_file(ent.path()).is_err() {
            b.illisibles += 1; // non supprimé : toujours sur le disque, donc compté avec ce qu'on n'a pas su traiter
            continue;
        }
        b.effaces += 1;
    }
    b
}

/// Ce qu'un fichier de spool est devenu à l'issue d'un passage : INGÉRÉ (et retiré), ou ABANDONNÉ —
/// mis en quarantaine, ou laissé en place pour un essai suivant. Les deux formes d'abandon se COMPTENT :
/// un fichier laissé en place « pour plus tard » qui ne s'ingère jamais est une perte au ralenti.
enum Sort {
    Ingere,
    Abandonne,
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
//  `P10.20-b` — UN LOT DONT LA LIGNE DU CATALOGUE N'A PAS ÉTÉ LUE N'EST PAS UN LOT NON ROUTABLE.
//
//  Avant : `resolve_ingest_target` rendait `None` pour une ligne de catalogue NON LUE comme pour un tenant
//  absent ou suspendu, et le lot partait en QUARANTAINE sous « tenant inconnu/suspendu » — ou était DÉTRUIT
//  si le déplacement échouait (`quarantine_spool_file`). Une panne de lecture passagère du plan de contrôle
//  écartait donc des événements valides d'un tenant qui existe.
//
//  Maintenant : le lot RESTE au spool, intact (ni quarantaine, ni effacement, rien d'ingéré ni compté comme
//  consommé), et il est COMPTÉ parmi les abandons du passage, comme un lot dont la transaction n'a pas été
//  prise — c'est ce compte que publie le bilan de la boucle d'ingestion et que lit la santé du composant
//  `ingest`. Le passage suivant (la boucle repasse à son rythme) relit la ligne et l'ingère sans geste.
//
//  LE JOURNAL, SANS UNE LIGNE PAR FICHIER ET PAR PASSAGE : la forme est celle du mémo CIM ci-dessus (un
//  ensemble BORNÉ, une ligne à la PREMIÈRE occurrence de la clé), avec le tenant pour clé. Une seule
//  différence, et elle est voulue : l'entrée est OUBLIÉE dès que la ligne du même tenant se relit (qu'elle
//  route le lot ou l'écarte), si bien qu'une panne SUIVANTE est dite à son tour au lieu de se taire pour la
//  vie du processus. Au plafond, on cesse de mémoriser ET de dire ; les lots restent comptés.
//
//  CE QUI BORNE L'ATTENTE : rien n'est jeté pendant la panne, donc le spool grossit. Deux gardes existantes
//  le voient sans rien ajouter ici : la profondeur de file (`metrics::spool_queue_depth`, composant `ingest`
//  jaune au-delà de son seuil de retard) et l'occupation du volume de données (composant `store`, jaune
//  puis rouge).
// ═══════════════════════════════════════════════════════════════════════════════════════════════

/// BORNE DU MÉMO des tenants dont la ligne non lue a déjà été dite. La clé vient du NOM du fichier de spool
/// (marqueur `#T#…#T#`) : la borne empêche un spool garni de noms distincts de faire croître le mémo sans fin.
pub(crate) const CATALOGUE_NON_LU_MEMO_MAX: usize = 256;

/// PREMIÈRE fois, depuis la dernière lecture réussie, que la ligne de ce tenant ne se lit pas ? Seam PUR
/// sur l'ensemble passé (le mémo du processus est `catalogues_non_lus_dits`). Au plafond : `false`.
pub(crate) fn noter_un_catalogue_non_lu(memo: &mut std::collections::HashSet<String>, tenant: &str) -> bool {
    if memo.len() >= CATALOGUE_NON_LU_MEMO_MAX {
        return false;
    }
    memo.insert(tenant.to_string())
}

/// Le mémo du processus. Un verrou empoisonné est repris tel quel (`PoisonError::into_inner`) : le mémo n'est
/// qu'un frein du journal, il n'a pas de raison de paniquer sur le chemin d'ingestion.
fn catalogues_non_lus_dits() -> &'static std::sync::RwLock<std::collections::HashSet<String>> {
    static DITS: std::sync::OnceLock<std::sync::RwLock<std::collections::HashSet<String>>> = std::sync::OnceLock::new();
    DITS.get_or_init(Default::default)
}

/// LA LIGNE, une fois par tenant et par panne. Le tenant est cité sous sa forme échappée (`{:?}`) : il vient
/// d'un nom de fichier, et un saut de ligne, un retour chariot, un NUL ou un guillemet n'y forgent pas de ligne.
fn dire_le_catalogue_non_lu(tenant: &str, cause: &rusqlite::Error) {
    let premiere = noter_un_catalogue_non_lu(
        &mut catalogues_non_lus_dits().write().unwrap_or_else(std::sync::PoisonError::into_inner),
        tenant,
    );
    if premiere {
        eprintln!(
            "[ingest] tenant {tenant:?} : ligne du catalogue des tenants NON LUE ({cause}) -> ses lots RESTENT au \
             spool, intacts (ni quarantaine, ni effacement, rien d'ingéré) et seront repris sans geste dès qu'elle \
             se relira. Dit une fois jusqu'à la prochaine lecture réussie de cette ligne ; chaque lot laissé est \
             compté à chaque passage parmi les abandons de l'ingestion (santé)."
        );
    }
}

/// La ligne de ce tenant s'est relue : la prochaine panne sera dite à son tour.
fn oublier_le_catalogue_non_lu(tenant: &str) {
    let dits = catalogues_non_lus_dits();
    if dits.read().unwrap_or_else(std::sync::PoisonError::into_inner).contains(tenant) {
        dits.write().unwrap_or_else(std::sync::PoisonError::into_inner).remove(tenant);
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
//  `P10.20-b` — UN LOT D'UN TENANT ACTIF DONT LA BASE NE S'OUVRE PAS N'EST PAS UN LOT NON ROUTABLE.
//
//  La ligne du catalogue est lue, le tenant est ACTIF, mais sa clé n'est pas résolue (coffre de secrets injoignable)
//  ou sa base n'a pas pu être ouverte ou préparée. Avant, `resolve_ingest_target` rendait `None` comme pour un tenant
//  absent ou suspendu, et le lot partait en QUARANTAINE (ou était DÉTRUIT si le déplacement échouait). Maintenant la
//  conduite est celle de la ligne non lue : le lot RESTE au spool, intact, il est COMPTÉ parmi les abandons du
//  passage (santé du composant `ingest`), et le passage qui trouve la base ouverte l'ingère sans geste.
//
//  LE JOURNAL : une ligne par tenant et par panne, dans la forme bornée du mémo de la ligne non lue, avec la classe
//  pour seconde clé (une classe différente est une panne nouvelle, dite), oubliée au premier passage qui route un lot
//  de ce tenant. Le tenant y est cité échappé ; la classe y est un mot FIXE ; le détail du résolveur ou du moteur est
//  dans la ligne de `state.rs` (`[multi-tenant] tenant …`), dite elle aussi une fois par panne.
//
//  CE QUI BORNE L'ATTENTE : comme pour la ligne non lue, rien n'est jeté pendant la panne, et rien ne borne le spool
//  dans ce chemin. La profondeur de file (composant `ingest`) et l'occupation du volume de données (composant
//  `store`) le montrent ; les abandons comptés à chaque passage alimentent la santé de l'ingestion.
// ═══════════════════════════════════════════════════════════════════════════════════════════════

/// Le mémo du processus des tenants non ouverts déjà dits au spool (seam pur : `state::noter_un_tenant_non_ouvert`,
/// borné par `state::TENANTS_NON_OUVERTS_MEMO_MAX`).
fn tenants_non_ouverts_dits_au_spool() -> &'static Mutex<HashMap<String, ClasseDuTenantNonOuvert>> {
    static DITS: std::sync::OnceLock<Mutex<HashMap<String, ClasseDuTenantNonOuvert>>> = std::sync::OnceLock::new();
    DITS.get_or_init(Default::default)
}

/// LA LIGNE DU SPOOL, une fois par tenant et par panne. Le tenant est cité échappé (`{:?}`) : il vient d'un nom de
/// fichier. La classe est un mot fixe ; aucun texte du résolveur ou du moteur n'y figure.
fn dire_le_tenant_non_ouvert_au_spool(tenant: &str, classe: ClasseDuTenantNonOuvert) {
    if noter_un_tenant_non_ouvert(&mut tenants_non_ouverts_dits_au_spool().lock(), tenant, classe) {
        eprintln!(
            "[ingest] tenant {tenant:?} : base du tenant NON ouverte ({}) -> ses lots RESTENT au spool, intacts (ni \
             quarantaine, ni effacement, rien d'ingéré) et seront repris sans geste dès qu'elle s'ouvrira. Ce n'est ni un \
             tenant inconnu ni un tenant suspendu. Dit une fois jusqu'à la prochaine ouverture réussie ; chaque lot laissé \
             est compté à chaque passage parmi les abandons de l'ingestion (santé).",
            classe.mot()
        );
    }
}

/// La base de ce tenant s'est ouverte : la prochaine panne sera dite à son tour.
fn oublier_le_tenant_non_ouvert_au_spool(tenant: &str) {
    let mut dits = tenants_non_ouverts_dits_au_spool().lock();
    if !dits.is_empty() {
        dits.remove(tenant);
    }
}

/// `P10.31-j` — le chemin et le texte du système d'un spool non énuméré, dits au journal une fois par cause.
static SPOOL_NON_ENUMERE_AU_JOURNAL: crate::bilan_de_tick::DetailAuJournal = crate::bilan_de_tick::DetailAuJournal::neuf();

/// UN PASSAGE SUR LE SPOOL. REND SON BILAN (`P4.1-r`) : `Illisible` si le répertoire n'a pas pu être
/// énuméré — la voie fichier de l'ingestion est alors MORTE pour ce passage, et le dire vaut mieux qu'un
/// retour muet qui laissait la boucle tourner « normalement » ; `Lue(n)` sinon, `n` = fichiers
/// abandonnés (entrée illisible, spool non routable, ligne du catalogue non lue, tenant actif non ouvert,
/// fichier illisible ou indécodable, batch refusé, panic capturé). Chaque abandon est aussi mis en quarantaine
/// ou laissé en place, comme avant ; un lot dont la ligne du catalogue n'a pas été lue, ou dont le tenant actif
/// n'a pas pu être ouvert, est TOUJOURS laissé en place.
///
/// `P10.31-j` — le bilan d'un spool non énuméré est publié à tout lecteur : il porte la classe de cause et une phrase
/// fixe, jamais le chemin du spool ni le texte du système, qui partent au journal une fois tant que la même cause dure
/// (`SPOOL_NON_ENUMERE_AU_JOURNAL` ; le passage revient toutes les cinq secondes).
pub(crate) fn ingest_once(mgr: &TenantDbManager, spool: &str) -> crate::bilan_de_tick::BilanDeTick {
    use crate::mesure_environnement::{cause_io, Mesure};
    let rd = match std::fs::read_dir(spool) {
        Ok(r) => {
            SPOOL_NON_ENUMERE_AU_JOURNAL.oublier();
            r
        }
        Err(e) => {
            SPOOL_NON_ENUMERE_AU_JOURNAL.dire(&format!("spool {spool} : {e}"));
            return Mesure::Illisible {
                cause: cause_io(&e),
                detail: format!("spool : répertoire non énuméré ({})", crate::bilan_de_tick::TEXTE_DU_SYSTEME_AU_JOURNAL),
            };
        }
    };
    let mut abandonnes = 0u32;
    // `P10.20-b` — LES TENANTS TROUVÉS NON OUVERTS DANS CE PASSAGE : UNE SEULE TENTATIVE D'OUVERTURE PAR TENANT ET PAR
    // PASSAGE. Rien ne garde l'échec d'une résolution d'un appel à l'autre (le client du coffre ne met en cache que ses
    // succès, `PreparedWriter::open` ne garde rien de ses échecs) : sans cette carte, CHAQUE lot gardé d'un tenant non ouvert
    // refaisait la tentative — un aller-retour au coffre (jusqu'à 10 s de lecture s'il ne répond pas) ou une ouverture et
    // une préparation de base —, dans le seul fil d'ingestion, à chaque passage, pour un coût qui croissait avec le retard
    // du tenant et retenait les lots de tous les autres. Les lots suivants du tenant sont laissés et comptés sous la classe
    // trouvée, sans nouvelle tentative ; le passage suivant retente une fois. La carte meurt avec le passage, et seul un
    // tenant dont la ligne du catalogue a été LUE et ACTIVE y entre : la population est celle du catalogue.
    let mut non_ouverts_du_passage: HashMap<String, ClasseDuTenantNonOuvert> = HashMap::new();
    for ent in rd {
        // Une entrée que l'énumération refuse est un fichier qu'on n'ingérera pas ce passage : comptée.
        let ent = match ent {
            Ok(e) => e,
            Err(_) => {
                abandonnes += 1;
                continue;
            }
        };
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let path = ent.path();
        // CONC-2 : corps PAR FICHIER isolé par catch_unwind — le fil d'ingest est une boucle infinie SANS
        // supervision (asymétrie avec les boucles connecteurs/destinations/rapports). Un panic sur un fichier
        // empoisonné est CAPTURÉ -> QUARANTAINE (données préservées, rejouables) + on CONTINUE : jamais de
        // boucle de panic (le fichier n'est plus re-sélectionné) ni d'arrêt SILENCIEUX de l'ingestion. Happy
        // path INCHANGÉ ; un `continue` de boucle devient un `return` de closure (MÊME flux de contrôle).
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // ROUTING FAIL-CLOSED (R8) : le tenant PORTEUR est encodé dans le nom (marqueur #T#…#T#, posé par
        // ingest_post/journal/minio) -> on résout SA base (writer + db_path). Mode 0 -> toujours (st.db,
        // st.db_path). Mode 1, tenant inconnu/suspendu -> QUARANTAINE (jamais d'insert dans une base client,
        // jamais de repli sur `default`) ; ligne du catalogue NON LUE, ou tenant actif dont la clé n'est pas
        // résolue ou la base pas ouverte -> le lot RESTE au spool (`P10.20-b`, cf. les bandeaux de
        // `dire_le_catalogue_non_lu` et `dire_le_tenant_non_ouvert_au_spool`). Fichier sans marqueur -> `default`
        // (collecteurs hôte centraux / mode 0 / fichiers en vol pré-migration = base opérateur/self).
        let tenant = spool_file_tenant(&name);
        // M2 : host LIÉ au token de l'agent émetteur (marqueur `#H#…#H#`, posé par ingest_post/journal_post
        // pour un agent à token lié). Some(h) -> ÉCRASE `event.host` de tous les events du fichier (un agent
        // ne peut donc pas forger le host d'un AUTRE agent). None -> comportement historique (host de l'event).
        let forced_host = spool_file_host(&name);
        // `P10.20-b` — tenant déjà trouvé non ouvert dans ce passage : le lot est laissé et compté comme au premier, sans
        // nouvelle tentative (cf. `non_ouverts_du_passage`). Un tenant absent de la carte n'est pas un échec : c'est le
        // chemin ordinaire, qui tente l'ouverture ci-dessous.
        if non_ouverts_du_passage.contains_key(&tenant) {
            if !crate::mesure_environnement::entree_de_spool_comptee(&name) {
                return Sort::Ingere;
            }
            dire_le_tenant_non_ouvert_au_spool(&tenant, non_ouverts_du_passage[&tenant]);
            return Sort::Abandonne;
        }
        let (handle, tdb_path) = match cible_d_ingestion_lu(mgr, &tenant) {
            Ok(OuvertureDuTenant::Servie(t)) => {
                oublier_le_catalogue_non_lu(&tenant);
                oublier_le_tenant_non_ouvert_au_spool(&tenant);
                t
            }
            Ok(OuvertureDuTenant::NonServable) => {
                oublier_le_catalogue_non_lu(&tenant);
                quarantine_spool_file(spool, &path, &name, "spool non routable (tenant inconnu/suspendu)");
                return Sort::Abandonne; // (closure CONC-2 : ex-`continue`)
            }
            // `P10.20-b` — tenant ACTIF dont la clé n'est pas résolue ou la base pas ouverte : ni quarantaine ni
            // effacement, le lot reste où il est, intact, et compte parmi les abandons du passage (cf. le bandeau de
            // `dire_le_tenant_non_ouvert_au_spool`). Sa ligne du catalogue a été lue : la panne de lecture est oubliée.
            // Une entrée qui n'est PAS un lot passe sans abandon ni ligne, comme pour la ligne non lue.
            Ok(OuvertureDuTenant::NonOuvert(cause)) => {
                oublier_le_catalogue_non_lu(&tenant);
                non_ouverts_du_passage.insert(tenant.clone(), cause.classe);
                if !crate::mesure_environnement::entree_de_spool_comptee(&name) {
                    return Sort::Ingere;
                }
                dire_le_tenant_non_ouvert_au_spool(&tenant, cause.classe);
                return Sort::Abandonne;
            }
            // `P10.20-b` — ni quarantaine ni effacement : le lot reste où il est, intact, et compte parmi les
            // abandons du passage ; le suivant relit la ligne. Une entrée qui n'est PAS un lot (le sous-répertoire
            // de quarantaine lui-même, tout nom hors convention) n'a rien à laisser ni à dire : elle passe comme
            // plus bas, sans abandon, et la profondeur de file l'ignore de même (`entree_de_spool_comptee`).
            Err(cause) => {
                if !crate::mesure_environnement::entree_de_spool_comptee(&name) {
                    return Sort::Ingere;
                }
                dire_le_catalogue_non_lu(&tenant, &cause);
                return Sort::Abandonne;
            }
        };
        let db = &handle;
        let db_path = tdb_path.as_str();
        if name.ends_with(".ndjson") {
            crate::INGEST_FILES_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed); // #51 DAY-2 : fichiers spool consommés
            // ING-1 : ne supprime le fichier QUE si le batch a été COMMITTÉ. Illisible (None) -> laissé pour
            // rejouer ; INSERT/COMMIT échoué (Some(Err(Annule))) -> QUARANTAINE (rejouable) au lieu d'une perte silencieuse.
            return match ingest_journal(db, db_path, &path, forced_host.as_deref()) {
                // illisible : laissé en place pour rejouer — et COMPTÉ, parce qu'un fichier qui reste
                // illisible à chaque passage n'est jamais ingéré et que rien d'autre ne le dirait.
                None => Sort::Abandonne,
                // `P10.26-s` — transaction NON PRISE : rien n'a été écrit, le lot est intact. Il RESTE au spool (ni
                // supprimé ni écarté) et il est compté ; le passage suivant le reprend. Mesuré avant : le lot entrait
                // dans la transaction d'un autre geste, la VALIDAIT, et le fichier était supprimé.
                Some(Err(LotNonEcrit::NonPris)) => Sort::Abandonne,
                Some(Ok(_)) => {
                    let _ = std::fs::remove_file(&path);
                    Sort::Ingere
                }
                Some(Err(LotNonEcrit::Annule(_))) => {
                    quarantine_spool_file(spool, &path, &name, "journald INSERT échoué (ROLLBACK du batch)");
                    Sort::Abandonne
                }
            }; // (closure CONC-2 : ex-`continue`)
        }
        if !name.ends_with(".json") {
            // Ni `.ndjson` ni `.json` : pas un fichier de spool (convention des récepteurs) — rien à ingérer,
            // rien d'abandonné. La profondeur de file (`entree_de_spool_comptee`) l'ignore de même.
            return Sort::Ingere; // (closure CONC-2 : ex-`continue`)
        }
        crate::INGEST_FILES_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed); // #51 DAY-2 : fichiers spool consommés
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => return Sort::Abandonne, // laissé en place pour rejouer, et compté (closure CONC-2 : ex-`continue`)
        };
        let v: Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(_) => {
                // Un fichier indécodable était SUPPRIMÉ : les événements d'un cycle de collecte
                // disparaissaient sans trace. Il part en quarantaine (conservé, examinable), et il est compté.
                quarantine_spool_file(spool, &path, &name, "JSON indécodable (fichier conservé pour examen)");
                return Sort::Abandonne; // (closure CONC-2 : ex-`continue`)
            }
        };
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("unknown").to_string();
        let ts = v.get("ts").and_then(|x| x.as_i64()).unwrap_or_else(now);
        let hash = v.get("hash").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let data = v.get("data").cloned().unwrap_or_else(|| json!({}));
        // M2 : host forcé (marqueur agent) GAGNE sur le host déclaré dans le fichier ; sinon host de l'event.
        let host = forced_host.as_deref().or_else(|| v.get("host").and_then(|x| x.as_str()));
        if kind == "events" {
            // ingestion générique d'events (FIM, agents Windows/Mac/Linux, réseau…) — UNE transaction par
            // fichier-spool (BEGIN IMMEDIATE/COMMIT, CALQUE du chemin journal) : ×3-10 débit ; dédup /
            // routing per-tenant / host forcé / origin PRÉSERVÉS (cf. `ingest_events_batch`).
            let conn = db.lock();
            let arr = data.get("events").or_else(|| v.get("events")).and_then(|e| e.as_array()).cloned().unwrap_or_default();
            // ROUTAGE ENVIRONNEMENT (P-HEC) : une enveloppe events peut PORTER `env_id` (posé par le récepteur
            // Firehose = env_id du connecteur push lié). Présent -> ingest_events_batch_env (stampe la colonne
            // env_id, comme un connecteur pull) ; ABSENT (agent/HEC/OTLP/MinIO/journal historiques) -> chemin
            // ingest_events_batch INCHANGÉ (env_id None -> 'prod') = ligne stockée BYTE-IDENTIQUE (parité mode 0).
            let committed = match v.get("env_id").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                Some(env) => ingest_events_batch_env(&conn, db_path, &arr, ts, host, forced_host.as_deref(), Some(env)).map(|(processed, _)| processed),
                None => ingest_events_batch(&conn, db_path, &arr, ts, host, forced_host.as_deref()),
            };
            drop(conn);
            return match committed {
                Ok(_) => {
                    let _ = std::fs::remove_file(&path);
                    Sort::Ingere
                }
                // `P10.26-s` — transaction NON PRISE : lot intact, LAISSÉ au spool et compté (même règle que journald).
                Err(LotNonEcrit::NonPris) => Sort::Abandonne,
                // ROLLBACK (fail-safe) -> quarantaine : données préservées/rejouables, pas de perte silencieuse ni de boucle.
                Err(LotNonEcrit::Annule(_)) => {
                    quarantine_spool_file(spool, &path, &name, "events INSERT échoué (ROLLBACK du batch)");
                    Sort::Abandonne
                }
            }; // (closure CONC-2 : ex-`continue`)
        }
        if kind == "metrics" {
            // Un fichier `metrics` SANS tableau `metrics` n'est pas « zéro métrique » : c'est une forme que
            // l'ingestion ne connaît pas. Avant, la transaction vide était commise et le fichier supprimé.
            let Some(arr) = data.get("metrics").and_then(|m| m.as_array()) else {
                quarantine_spool_file(spool, &path, &name, "metrics sans tableau `metrics` (forme inconnue, fichier conservé)");
                return Sort::Abandonne;
            };
            let conn = db.lock();
            // ING-1 : UNE transaction par fichier (CALQUE de la voie events) -> l'insert des métriques est
            // ATOMIQUE. Sur échec -> ROLLBACK + QUARANTAINE (rejouable, pas de ré-insertion partielle au
            // retry) au lieu d'avaler l'erreur et de supprimer le fichier (perte silencieuse sous disque plein).
            // CONC-3 : garde RAII `Txn` (BEGIN IMMEDIATE au begin ; ROLLBACK au Drop sauf `.commit()`). Un panic
            // entre BEGIN et le terminateur — capturé par le catch_unwind CONC-2 par-fichier ci-dessus — LIBÈRE
            // quand même l'écrivain PROCESS-GLOBAL (sinon transaction ouverte fuitée -> toutes les écritures
            // suivantes « cannot start a transaction within a transaction »). Succès + erreur d'insert = byte-identiques.
            // `P10.26-s` — `None` = transaction NON PRISE : le lot RESTE au spool, intact et compté, au lieu de partir en
            // quarantaine. Mesuré avant (transaction d'un autre geste pendante) : un `BEGIN` refusé ÉCARTAIT le lot
            // — conservé, mais sorti du flux, et rien ne le rejoue sans geste de l'exploitant.
            let committed = match Txn::begin(&conn) {
                Err(refus) => {
                    // Un `BEGIN` refusé par le support est compté au composant `store` ; un verrou ne l'est pas. La ligne
                    // reste celle de `dire_la_transaction_non_ouverte`, qui ne classe rien.
                    crate::sqlite_plafond::journaliser_si_erreur_du_support(&refus);
                    dire_la_transaction_non_ouverte(&conn, "ingest", "lot de métriques du spool", &refus);
                    None
                }
                Ok(tx) => {
                    let mut ok = true;
                    for m in arr {
                        let name = m.get("name").and_then(|x| x.as_str()).unwrap_or("");
                        let val = m.get("value").and_then(|x| x.as_f64()).unwrap_or(0.0);
                        if !name.is_empty() {
                            // COUTURE STORE (data-plane) : `labels=None` == littéral NULL du legacy -> ligne identique.
                            // Erreur du support comptée au composant `store` (une seule par lot : la boucle s'arrête) ;
                            // la ligne dit le refus avec le code étendu, sans le nom de la métrique (lu dans le lot) ;
                            // celle de la mise en quarantaine suit, plus bas.
                            if let Err(e) = store().insert_metric(&conn, &MetricRow { ts, name: name.to_string(), labels: None, value: val, host: host.map(|s| s.to_string()) }) {
                                crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                                eprintln!("[ingest] metrics INSERT refusé -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                                ok = false;
                                break;
                            }
                        }
                    }
                    // ok -> COMMIT (Txn::commit) ; !ok -> Drop(tx) = ROLLBACK, COMMIT non tenté. Un COMMIT refusé est
                    // déjà annulé quand son `Err` arrive ici (le garde, consommé par `Txn::commit`, tombe dans son `Drop`
                    // = ROLLBACK, comme avant) ; il est classé et dit ici, `Txn::commit` ne classant rien.
                    if !ok {
                        Some(false)
                    } else {
                        match tx.commit() {
                            Ok(()) => Some(true),
                            Err(e) => {
                                crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                                eprintln!("[ingest] metrics COMMIT refusé -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                                Some(false)
                            }
                        }
                    }
                }
            };
            drop(conn);
            return match committed {
                None => Sort::Abandonne,
                Some(true) => {
                    let _ = std::fs::remove_file(&path);
                    Sort::Ingere
                }
                Some(false) => {
                    quarantine_spool_file(spool, &path, &name, "metrics INSERT échoué (ROLLBACK du batch)");
                    Sort::Abandonne
                }
            }; // (closure CONC-2 : ex-`continue`)
        }
        // ING-1 : snapshot/firewall/controls en UNE transaction (CALQUE de la voie events). Sur échec d'une
        // écriture (insert snapshot / heartbeat / alerte) -> ROLLBACK + QUARANTAINE (rejouable) au lieu
        // d'avaler l'erreur et de supprimer le fichier -> pas de perte silencieuse d'un snapshot de posture.
        let committed = {
            let conn = db.lock();
            // CONC-3 : garde RAII `Txn` (cf. bloc metrics ci-dessus) — un panic entre BEGIN et le terminateur,
            // capturé par le catch_unwind CONC-2 par-fichier, LIBÈRE quand même l'écrivain PROCESS-GLOBAL au
            // Drop (ROLLBACK) au lieu de fuiter une transaction ouverte. Succès + erreur d'écriture = byte-identiques.
            // `done` LIÉ (pas en position de queue) : le temporaire `Result<Txn>` est ainsi dropé AVANT `conn`.
            // `P10.26-s` — `None` = transaction NON PRISE : lot laissé au spool (même règle que les métriques).
            let done = match Txn::begin(&conn) {
                Err(refus) => {
                    // Même règle que le `BEGIN` du lot de métriques : compté s'il accuse le support, ligne inchangée.
                    crate::sqlite_plafond::journaliser_si_erreur_du_support(&refus);
                    dire_la_transaction_non_ouverte(&conn, "ingest", "lot d'instantané du spool", &refus);
                    None
                }
                Ok(tx) => {
                    let mut ok = true;
                    // SÉRIE = (kind, host) — cf. le bandeau `SnapshotSeries` de `ingest/store.rs`. C'est le SEUL
                    // point d'écriture de la voie snapshot : la comparaison d'état, le heartbeat ET les clés
                    // d'alerte ci-dessous en DÉRIVENT, donc aucune des trois ne peut confondre deux machines.
                    let serie = SnapshotSeries::new(&kind, host);
                    // `P10.20-b` — UNE EMPREINTE NON LUE N'EST PAS « AUCUNE LIGNE » : elle est DITE au journal, puis
                    // l'instantané est inscrit comme un état neuf. Le `.ok()` d'avant faisait le même geste en
                    // silence. Inscrire plutôt que laisser le lot au spool : une cellule illisible de la dernière
                    // ligne bloquerait sinon chaque rapport de cette machine, alors qu'une ligne neuve, lisible,
                    // devient la dernière de la série et la répare ; le prix est une ligne de plus, jamais une perte.
                    // LIMITE : la réparation suppose un `ts` entrant PLUS RÉCENT que la ligne illisible (`ORDER BY ts
                    // DESC`) ; un rapport daté avant elle la laisse dernière, et chaque rapport suivant de ce genre
                    // rejoue l'aveu et ajoute une ligne, jusqu'à ce qu'un rapport plus récent arrive.
                    let last: Option<String> = match serie.dernier_hash(&conn) {
                        Ok(last) => last,
                        Err(e) => {
                            // La ligne NOMME la série (genre et machine) : sans eux, l'exploitant ne sait pas quelle
                            // série relire. Les deux viennent du fichier déposé (enveloppe, ou marqueur de machine
                            // liée) : écrits échappés (`{:?}`), une saisie ne forge pas de ligne de journal.
                            let genre = format!("{kind:?}");
                            let machine = match host {
                                Some(h) => format!("de la machine {h:?}"),
                                None => "sans machine".to_string(),
                            };
                            eprintln!(
                                "[ingest] WARN instantané {genre} du spool {machine} : la dernière empreinte de sa série n'a pas \
                                 été lue ({}) — l'instantané est inscrit comme un état neuf, pas comme un battement",
                                crate::bilan_de_tick::cause_sql(&e)
                            );
                            None
                        }
                    };
                    if hash.is_empty() || last.as_deref() != Some(hash.as_str()) {
                        // COUTURE STORE (data-plane). kind/hash CLONÉS (réutilisés dans la branche else = heartbeat).
                        // Erreur du support comptée au composant `store` ; la ligne dit le refus avec le code étendu,
                        // sans le genre ni la machine (lus dans le lot) ; celle de la quarantaine suit.
                        if let Err(e) = store().insert_snapshot(&conn, &SnapshotRow { ts, kind: kind.clone(), hash: hash.clone(), data: data.to_string(), host: host.map(|s| s.to_string()) }) {
                            crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                            eprintln!("[ingest] snapshot INSERT refusé -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                            ok = false;
                        }
                    } else {
                        // même état (hash inchangé) -> on TOUCHE le ts du dernier snapshot DE CETTE SÉRIE = heartbeat.
                        // Sinon un capteur stable (ex Control Catalog 3-manquants constants) est marqué "muet" à tort
                        // (dédup) — et, sans le filtre d'hôte, on rajeunissait la ligne de la machine d'à côté.
                        // Même règle que l'inscription d'un instantané neuf.
                        if let Err(e) = serie.toucher_le_dernier(&conn, ts) {
                            crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                            eprintln!("[ingest] snapshot battement refusé -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                            ok = false;
                        }
                    }
                    if ok && kind == "firewall" {
                        let fw_ok = data
                            .get("control_docker_lockdown")
                            .and_then(|c| c.get("ok"))
                            .and_then(|b| b.as_bool())
                            .unwrap_or(true);
                        if !fw_ok {
                            // 1 alerte par JOUR et PAR MACHINE : le constat décrit l'état d'UNE machine (l'INSERT
                            // lie d'ailleurs `host`). MESURÉ sans l'hôte : 5 machines sans lockdown -> 1 alerte.
                            let dedup = serie.cle_alerte(&format!("fw-lockdown-{}", ts / 86400));
                            // Une alerte refusée annule le lot (comme avant) ; elle est classée et dite, la règle nommée
                            // par son littéral (jamais un texte du lot).
                            if let Err(e) = conn.execute(
                                "INSERT OR IGNORE INTO alert(ts,rule,severity,title,detail,dedup,host,basis,basis_ref) \
                                 VALUES(?1,'firewall.lockdown',3,?2,?3,?4,?5,?6,?7)",
                                params![ts, "Contrôle firewall docker-lan-lockdown ABSENT", data.to_string(), dedup, host, crate::fondement::Fondement::Instantane.mot(), kind],
                            ) {
                                crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                                eprintln!("[ingest] snapshot alerte firewall.lockdown refusée -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                                ok = false;
                            }
                        }
                    }
                    if ok && kind == "controls" {
                        let failed = data.get("failed").and_then(|x| x.as_i64()).unwrap_or(0);
                        // P11.18-i — L'ÉNONCÉ EST COMPOSÉ DE CE QUI EST DÉJÀ LÀ. La charge nomme les contrôles,
                        // l'INSERT lie déjà la machine, et la série d'instantanés porte le dernier état
                        // DIFFÉRENT de cette machine : aucune donnée nouvelle n'entre ici (cf. le module).
                        let etat = crate::controles_de_defense::lire_le_catalogue(&data);
                        if failed > 0 {
                            // dédup sur l'ÉTAT (hash) + jour, PAR MACHINE : 1 alerte/jour tant que l'état de CETTE
                            // machine ne change pas (avant : /3600 = toutes les heures = verbeux pour un manque
                            // persistant). L'hôte manquait à la clé alors que le `hash` dédupliqué est celui d'UNE
                            // machine — MESURÉ : 5 machines à 2 contrôles manquants (même hash) -> 1 alerte.
                            let dedup = serie.cle_alerte(&format!("controls-{}-{}", hash, ts / 86400));
                            // Lu APRÈS l'écriture de l'instantané courant : la ligne courante s'exclut par son
                            // empreinte, la borne rendue est donc bien celle de l'état PRÉCÉDENT.
                            let depuis = crate::controles_de_defense::dernier_etat_different(&conn, host, &hash)
                                .and_then(|t| crate::controles_de_defense::jour_utc(&conn, t));
                            let titre = crate::controles_de_defense::enonce_des_manquants(&etat, failed, host, depuis.as_deref());
                            if let Err(e) = conn.execute(
                                "INSERT OR IGNORE INTO alert(ts,rule,severity,title,detail,dedup,host,basis,basis_ref) \
                                 VALUES(?1,'control.catalog',3,?2,?3,?4,?5,?6,?7)",
                                params![ts, titre, data.to_string(), dedup, host, crate::fondement::Fondement::Instantane.mot(), kind],
                            ) {
                                crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                                eprintln!("[ingest] snapshot alerte control.catalog refusée -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                                ok = false;
                            }
                        }
                        // UN CATALOGUE VIDE SE DIT. `failed=0` sur un catalogue vide est la valeur la PLUS
                        // rassurante de la série et ne mesure rien : la posture serait verte parce que personne
                        // ne regarde. La condition est DÉRIVÉE de la charge (« zéro contrôle évalué »), jamais de
                        // la raison — outil absent, catalogue retiré, contrôles tous désactivés y tombent pareil.
                        // Sévérité 2 : c'est un TROU DE COUVERTURE (même rang que l'aveu d'indisponibilité d'un
                        // capteur), pas une défense connue tombée. Dédup (hôte, jour) : un seul état possible.
                        if ok && etat.declare_vide() {
                            let dedup = serie.cle_alerte(&format!("controls-vides-{}", ts / 86400));
                            if let Err(e) = conn.execute(
                                "INSERT OR IGNORE INTO alert(ts,rule,severity,title,detail,dedup,host,basis,basis_ref) \
                                 VALUES(?1,'control.catalog.vide',2,?2,?3,?4,?5,?6,?7)",
                                params![ts, crate::controles_de_defense::enonce_du_catalogue_vide(host), data.to_string(), dedup, host, crate::fondement::Fondement::Instantane.mot(), kind],
                            ) {
                                crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                                eprintln!("[ingest] snapshot alerte control.catalog.vide refusée -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                                ok = false;
                            }
                        }
                    }
                    // ok -> COMMIT (Txn::commit) ; !ok -> Drop(tx) = ROLLBACK, COMMIT non tenté. Un COMMIT refusé, déjà
                    // annulé par le `Drop` du garde, est classé et dit ici (même règle que les métriques).
                    if !ok {
                        Some(false)
                    } else {
                        match tx.commit() {
                            Ok(()) => Some(true),
                            Err(e) => {
                                crate::sqlite_plafond::journaliser_si_erreur_du_support(&e);
                                eprintln!("[ingest] snapshot COMMIT refusé -> lot annulé : {}", crate::sqlite_plafond::decrire_l_erreur(&e));
                                Some(false)
                            }
                        }
                    }
                }
            };
            done
        };
        match committed {
            None => Sort::Abandonne,
            Some(true) => {
                let _ = std::fs::remove_file(&path);
                Sort::Ingere
            }
            Some(false) => {
                quarantine_spool_file(spool, &path, &name, "snapshot INSERT échoué (ROLLBACK du batch)");
                Sort::Abandonne
            }
        }
        })); // fin du corps par-fichier isolé (CONC-2)
        match res {
            Ok(Sort::Ingere) => {}
            Ok(Sort::Abandonne) => abandonnes += 1,
            Err(_) => {
                abandonnes += 1;
                quarantine_spool_file(spool, &path, &name, "panic interne pendant l'ingest (capturé)");
            }
        }
    }
    Mesure::Lue(abandonnes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Adresse du premier octet d'une chaîne portée par le lot. C'est l'INSTRUMENT : une recopie en
    /// profondeur ré-alloue, donc la change ; un déplacement ne peut pas la changer. Elle ne peut pas
    /// non plus coïncider par accident, puisque l'exemplaire d'origine reste alloué pendant la mesure.
    fn adresse_du_premier_message(lot: &[Value]) -> usize {
        lot[0].get("message").and_then(|m| m.as_str()).expect("le lot fabriqué porte un message").as_ptr() as usize
    }

    /// `P6.9-c` — L'ENVELOPPE DÉPLACE SON LOT, ET REND EXACTEMENT LES MÊMES OCTETS QU'AVANT.
    ///
    /// Le lot est FABRIQUÉ ici : ce témoin ne dépend d'aucun état du dépôt ni d'aucune requête réelle.
    ///
    /// L'INSTRUMENT EST VALIDÉ DANS LES DEUX SENS DANS LE MÊME CORPS. Témoin NÉGATIF : la conversion
    /// empruntante de `serde_json` — celle qu'employait le bras de repli de la macro — rend une adresse
    /// DIFFÉRENTE, donc l'identité d'adresse sait dire « recopié ». Témoin POSITIF : la construction du
    /// point commun rend la MÊME adresse. Sans le négatif, l'égalité pourrait être vraie parce que
    /// l'instrument ne mesure rien.
    ///
    /// MUTATION : remplacer le déplacement du lot par une duplication dans `enveloppe_events` ⇒
    /// `adresse_deplacee` cesse d'égaler `adresse_avant` ⇒ ROUGE. Retirer une clé de l'enveloppe, ou en
    /// changer une valeur ⇒ les octets cessent d'égaler ceux de la forme attendue ⇒ ROUGE.
    ///
    /// CE QU'IL NE PROUVE PAS : le PIC mémoire d'une requête réelle. Il prouve la propriété d'où le pic
    /// découle — que le lot n'existe qu'en un exemplaire — pas le nombre d'octets d'un OTLP de production.
    #[test]
    fn l_enveloppe_deplace_son_lot_et_rend_les_memes_octets() {
        let mut lot: Vec<Value> = Vec::new();
        for i in 0..8i64 {
            let mut ev = serde_json::Map::new();
            ev.insert("ts".to_string(), Value::from(1_756_500_000i64 + i));
            ev.insert("source".to_string(), Value::String("p69c".to_string()));
            ev.insert("message".to_string(), Value::String(format!("evenement fabrique numero {i}")));
            lot.push(Value::Object(ev));
        }
        let adresse_avant = adresse_du_premier_message(&lot);
        let lot_temoin = lot.clone();

        // TÉMOIN NÉGATIF DE L'INSTRUMENT — la conversion EMPRUNTANTE recopie l'arbre en profondeur.
        let recopie = serde_json::to_value(&lot).expect("conversion");
        let adresse_recopiee = adresse_du_premier_message(recopie.as_array().expect("tableau"));
        assert_ne!(
            adresse_avant, adresse_recopiee,
            "instrument INVALIDE : une recopie en profondeur doit changer l'adresse, sinon l'égalité ne prouve rien"
        );
        drop(recopie);

        // TÉMOIN POSITIF — la construction du point commun DÉPLACE.
        let enveloppe = enveloppe_events(lot, None);
        let adresse_deplacee = adresse_du_premier_message(enveloppe["events"].as_array().expect("tableau"));
        assert_eq!(
            adresse_avant, adresse_deplacee,
            "le lot doit être DÉPLACÉ dans l'enveloppe : une adresse différente signifie qu'il a été recopié"
        );

        // SORTIE INCHANGÉE, OCTET POUR OCTET. La référence n'est pas rebâtie par le code testé : elle est
        // ANALYSÉE depuis un texte écrit ici, donc la comparaison n'est pas circulaire. L'ordre des clés
        // n'entre pas dans la comparaison — sans `preserve_order`, une `Map` est un `BTreeMap`.
        let octets = serde_json::to_vec(&enveloppe).expect("sérialisation");
        let attendu_texte = format!(
            "{{\"ts\":{},\"host\":{},\"kind\":\"events\",\"events\":{}}}",
            enveloppe["ts"], enveloppe["host"],
            serde_json::to_string(&lot_temoin).expect("lot témoin")
        );
        let attendu: Value = serde_json::from_str(&attendu_texte).expect("référence analysable");
        assert_eq!(
            octets,
            serde_json::to_vec(&attendu).expect("référence sérialisable"),
            "les octets publiés au spool doivent être ceux d'avant le correctif"
        );

        // La variante des surfaces liées à un connecteur : `env_id` est déplacé lui aussi, et il apparaît.
        let avec_env = enveloppe_events(lot_temoin.clone(), Some("prod".to_string()));
        assert_eq!(avec_env["env_id"], Value::String("prod".to_string()), "`env_id` doit être porté par l'enveloppe");
        assert_eq!(avec_env["events"].as_array().map(|a| a.len()), Some(lot_temoin.len()), "le lot traverse entier");
    }
}
