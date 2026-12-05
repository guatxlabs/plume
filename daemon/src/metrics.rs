//! DAY-2 OPS (#51) — SELF-MÉTRIQUES & SANTÉ PAR COMPOSANT. Compteurs/jauges PROCESS-GLOBAUX (atomics)
//! incrémentés EN LIGNE sur les chemins déjà chauds (HTTP, ingest, recherche, scheduler) — JAMAIS un scan
//! de `event` par requête (doctrine 2 Go). `gather_prom` produit l'exposition Prometheus texte ; `gather_json`
//! la même donnée pour le panneau UI « Système » ; `component_health` dérive un état R/J/V par sous-système
//! (ingest / détection / rollups / store / forwarder / passes de fond / restauration) depuis la fraîcheur +
//! les horodatages de tick + les compteurs d'erreur. `P10.7-x` : le lien composant -> passes de fond est
//! lu dans `bilan_de_tick::COMPOSANTS`, et TOUT ce qu'aucun composant nommé ne revendique tombe dans le
//! composant « passes de fond » — un aveu publié n'a plus d'endroit où se perdre. Additif : rien de ceci n'altère une réponse HTTP ni une écriture DB -> mode 0
//! byte-identique (les atomics sont invisibles du client).
use crate::*;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

// ---------- compteurs / jauges process-globaux (mis à jour EN LIGNE, coût ~1 ns) ----------
/// Requêtes HTTP servies (toutes routes) — bumpé dans `security_headers` (une couche déjà traversée par
/// TOUTES les requêtes) : aucune nouvelle couche, aucune State requise, invisible du client.
pub(crate) static HTTP_REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Réponses 5xx (erreurs serveur) — signal d'anomalie côté opérateur.
pub(crate) static HTTP_5XX_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Events ingérés depuis le démarrage (compteur monotone) — bumpé dans `ingest_events_batch_env`.
pub(crate) static INGEST_EVENTS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Fichiers spool consommés — bumpé dans `ingest_once`.
pub(crate) static INGEST_FILES_TOTAL: AtomicU64 = AtomicU64::new(0);
/// P-HEC (LOW#2) — batches PUSH (Firehose/Pub-Sub) ACCEPTÉS mais mappés à ZÉRO event (base64/JSON indécodable
/// ou field_map/records_path mal configuré). Rend OBSERVABLE un misconfig de source push qui, sinon, serait
/// silencieusement ACK-droppé (200/204) : un compteur qui grimpe sans `ingest_events_total` correspondant.
pub(crate) static PUSH_ZERO_MAP_TOTAL: AtomicU64 = AtomicU64::new(0);
/// `P4.12-f` — UNE CLÉ POSÉE PAR UN PRODUCTEUR A FAIT TAIRE UN RENOMMAGE DÉCLARÉ PAR LE CLIENT. La
/// précédence « collecteur > parseur » est un invariant voulu (`dfield_put`) ; ce qui ne l'était pas,
/// c'est le SILENCE : un client qui avait déposé un parseur déclaratif capturant `src_ip` voyait son
/// mapping devenir un no-op dès que l'agent posait la clé, sans compteur ni ligne de journal. Compté
/// ici quand la valeur du parseur DIFFÈRE de celle qui est déjà posée (une valeur égale ne fait taire
/// rien), et ventilé par CLÉ dans une table bornée — c'est la clé, pas la source, qui dit à
/// l'exploitant quel mapping ne s'applique plus.
pub(crate) static INGEST_CHAMP_PREEMPTE_TOTAL: AtomicU64 = AtomicU64::new(0);
/// LA CLÉ QUI REÇOIT CE QUI DÉPASSE LE PLAFOND D'UNE VENTILATION BORNÉE.
pub(crate) const CLE_DES_AUTRES: &str = "(autres)";
/// L'ENTRÉE DE `cle` DANS UNE VENTILATION BORNÉE : la sienne si elle existe, une neuve tant que le plafond n'est pas
/// atteint, sinon celle de `CLE_DES_AUTRES` — le compte n'est jamais perdu, seule sa ventilation l'est. Un seul auteur pour
/// les ventilations bornées : champs préemptés (`P4.12-f`), sources sans adresse (`P4.12-b`), `BEGIN` refusés par journal
/// (`P10.27-h`, `comptes_de_transaction`) — les deux premières en gardaient chacune une copie en ligne.
pub(crate) fn entree_sous_plafond<'m, V: Default>(
    ventilation: &'m mut std::collections::BTreeMap<String, V>,
    cle: &str,
    plafond: usize,
) -> &'m mut V {
    let cle = if ventilation.contains_key(cle) || ventilation.len() < plafond { cle } else { CLE_DES_AUTRES };
    ventilation.entry(cle.to_string()).or_default()
}
/// LE COMPTE ET LA DERNIÈRE CAUSE D'UNE CLÉ, forme `(n, dernière cause)` : le compte monte, la cause est REMPLACÉE par
/// celle du DERNIER refus. Un seul auteur pour les ticks aveugles (`P10.7-f`) et les gestes de fond non validés
/// (`P10.26-d`, `comptes_de_transaction`).
pub(crate) fn consigner_avec_sa_derniere_cause(
    ventilation: &mut std::collections::BTreeMap<String, (u64, String)>,
    cle: &str,
    cause: String,
) {
    let e = ventilation.entry(cle.to_string()).or_insert((0, String::new()));
    e.0 += 1;
    e.1 = cause;
}
pub(crate) static CHAMPS_PREEMPTES: std::sync::Mutex<std::collections::BTreeMap<String, u64>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
pub(crate) const CHAMPS_PREEMPTES_PLAFOND: usize = 64;
pub(crate) fn compter_un_champ_preempte(cle: &str) {
    INGEST_CHAMP_PREEMPTE_TOTAL.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut m) = CHAMPS_PREEMPTES.lock() {
        *entree_sous_plafond(&mut m, cle, CHAMPS_PREEMPTES_PLAFOND) += 1;
    }
}
/// `P4.12-b` — UN ÉVÉNEMENT INDEXÉ SANS ADRESSE SOURCE, COMPTÉ PAR SOURCE (seulement s'il pouvait en porter une,
/// cf. `EVENEMENTS_SANS_ADRESSE_PAR_NATURE`). Six voies d'entrée n'ont aucun
/// renommage champ->champ hors du moteur des processeurs : un attribut d'adresse qui arrive sous un nom que
/// la promotion ne lit pas laisse `src_ip` vide, et les règles par entité s'appliquent au vide en silence
/// (`P4.12-a`). Ce compte est pris APRÈS les processeurs, sur la ligne telle qu'elle est écrite — donc une
/// règle RENAME qui remplit la colonne le fait descendre, et c'est la mesure de son effet. Ventilé par
/// SOURCE dans une table bornée comme `P4.12-f` l'est par clé : c'est la source qui dit à l'exploitant
/// quel producteur n'alimente pas les règles par adresse. Depuis le démarrage du processus, jamais persisté.
pub(crate) static INGEST_SANS_ADRESSE_SOURCE_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static SOURCES_SANS_ADRESSE: std::sync::Mutex<std::collections::BTreeMap<String, u64>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
pub(crate) const SOURCES_SANS_ADRESSE_PLAFOND: usize = 64;
/// LES ÉVÉNEMENTS QUI NE PEUVENT PAS PORTER D'ADRESSE DISTANTE PAR NATURE, en UNE liste nommée,
/// jugée au même endroit pour les deux voies d'ingestion (générique et journald) : `(source, catégorie)`,
/// `"*"` = toute source. Les compter « sans adresse source » faisait dire à la page des sources qu'un
/// processeur rename manquait là où aucune adresse n'existe à renommer (battements de santé, aveux de
/// configuration, exécution locale, accès fichier). Le joker n'est posé QUE pour ce que le démon et ses
/// capteurs émettent sur eux-mêmes ; tout le reste est une paire lue chez le capteur qui l'émet, pour
/// qu'une source tierce (IdP, cloud) de même catégorie reste comptée (le doute compte). Preuve :
/// - `health` : le battement partagé `heartbeat` (collectors/lib.sh:476-481) et celui
///   d'engagement-adapter (collectors/engagement-adapter.sh:690) n'ont aucun champ d'adresse ;
/// - `config` : l'auto-report et l'aveu d'indisponibilité (collectors/lib.sh:625,
///   collectors/conntrack.sh:197, collectors/auditd.sh:48 et :380) décrivent le capteur, pas un pair ;
/// - `exec` d'auditd, de windows-security et de `WinEventLog:Security` : un execve local
///   (collectors/auditd.sh:243-249 : auid, uid, exe, comm, key) et l'événement 4688 de création de processus,
///   qu'il vienne du collecteur PowerShell (collectors/windows/plume-collector.ps1:706) ou de l'agent Rust
///   (agent/src/source/windows.rs:426, source `WinEventLog:<canal>` posée à :606) ;
/// - `tamper` d'auditd : une écriture sur un fichier surveillé (collectors/auditd.sh:272-282 : key, path, syscall) ;
/// - `account` d'auditd et de windows-security : une gestion de compte locale (collectors/auditd.sh:250-256,
///   aucun `addr` retenu ; collectors/windows/plume-collector.ps1:709, 4720 et voisins) ;
/// - `integrity` d'integrity : l'empreinte d'un fichier surveillé (collectors/integrity.sh:295, aucun pair) ;
/// - `auth` de `sudo` et `su` : la voie journald (collectors/journal.sh:58, `_COMM` = source) pose `auth` en
///   dur (daemon/src/ingest/mod.rs, `ingest_journal_lines`) ; une élévation locale n'a pas de pair. `sshd`
///   et `sshd-session` restent comptés, SAUF leurs lignes d'ouverture et de fermeture de session (règle de
///   contenu, `ADRESSE_ABSENTE_SELON_LE_CONTENU`) : une ligne d'authentification sshd porte l'adresse du
///   client (« … from <ip> port … », lue par `extract_src_ip`), une ligne pam de session n'en porte aucune ;
/// - `data` SEULEMENT pour les sources dont la donnée est locale : dataaccess (accès fichier,
///   collectors/dataaccess.sh:194), dataacl (droits d'un chemin, collectors/dataacl.sh:83), kube-rbac
///   (liaisons de rôles, collectors/kube-rbac.sh:90), minio (inventaire, collectors/minio.sh:96-113).
///   `minio-audit` reste compté : c'est un accès S3 par un client distant (daemon/src/ingest/minio.rs:165).
/// `auth`, `network`, `ban`, `web`, `firewall` et toute catégorie hors liste restent comptés, pour toute
/// source hors des paires ci-dessus. Les cas jugés sur le CONTENU, pas sur la paire :
/// `ADRESSE_ABSENTE_SELON_LE_CONTENU`.
pub(crate) const EVENEMENTS_SANS_ADRESSE_PAR_NATURE: &[(&str, &str)] = &[
    ("*", "health"),
    ("*", "config"),
    ("auditd", "exec"),
    ("windows-security", "exec"),
    ("WinEventLog:Security", "exec"),
    ("auditd", "tamper"),
    ("auditd", "account"),
    ("windows-security", "account"),
    ("integrity", "integrity"),
    ("sudo", "auth"),
    ("su", "auth"),
    ("dataaccess", "data"),
    ("dataacl", "data"),
    ("kube-rbac", "data"),
    ("minio", "data"),
];
/// LES LIGNES QUI DISENT ELLES-MÊMES N'AVOIR AUCUN PAIR, jugées sur le CONTENU du sac `fields` écrit :
/// `(source, catégorie, champ, valeur)`. Les trois termes et la valeur décident ensemble ; le sac n'est relu
/// que pour une paire (source, catégorie) nommée ici, et seulement sur une ligne déjà sans `src_ip`.
/// - auditd, échec d'authentification (`USER_AUTH res=failed`, collectors/auditd.sh:258-263) : le champ
///   `addr` est celui que le noyau écrit, et `addr=?` est son aveu qu'aucun pair n'existe (sudo, su,
///   console). Une adresse IPv4 a déjà rempli `src_ip` (collectors/auditd.sh:297 ne promeut que chiffres et
///   points) ; une adresse IPv6, un NOM d'hôte ou un champ absent reste compté (une adresse existe ou peut
///   exister, non promue) ;
/// - sshd et sshd-session, voie journald : `journal_action` (daemon/src/ingest/mod.rs) range « session
///   opened » en `action=session_open` et « session closed » en `action=session_close` ; ces lignes pam
///   (`pam_unix(sshd:session): session opened for user <u>(uid=…) by …`) ne portent aucune adresse, et
///   seraient comptées sur tout hôte où l'on se connecte. Toute autre ligne sshd sans adresse reste comptée ;
/// - `WinEventLog:Security` en `auth`, gestion de comptes de l'agent Rust : l'agent range 4720, 4722, 4724,
///   4725, 4726, 4728, 4732, 4735, 4738 et 4740 en `auth` (agent/src/source/windows.rs:408-417, écart connu
///   avec le collecteur PowerShell qui les range en `account`, docs/CIM.md §5.5) et écrit l'identifiant dans
///   `event_id`, en NOMBRE (agent/src/source/windows.rs:571). Ces lignes décrivent un compte créé, modifié ou
///   verrouillé, sans pair ; la même gestion sous `windows-security/account` est déjà exclue par nature. Les
///   ouvertures de session (4624, 4625…) de la même paire restent comptées.
/// Le champ est lu en chaîne, ou en nombre comparé à sa forme décimale (`event_id`).
pub(crate) const ADRESSE_ABSENTE_SELON_LE_CONTENU: &[(&str, &str, &str, &str)] = &[
    ("auditd", "auth", "addr", "?"),
    ("sshd", "auth", "action", "session_open"),
    ("sshd", "auth", "action", "session_close"),
    ("sshd-session", "auth", "action", "session_open"),
    ("sshd-session", "auth", "action", "session_close"),
    ("WinEventLog:Security", "auth", "event_id", "4720"),
    ("WinEventLog:Security", "auth", "event_id", "4722"),
    ("WinEventLog:Security", "auth", "event_id", "4724"),
    ("WinEventLog:Security", "auth", "event_id", "4725"),
    ("WinEventLog:Security", "auth", "event_id", "4726"),
    ("WinEventLog:Security", "auth", "event_id", "4728"),
    ("WinEventLog:Security", "auth", "event_id", "4732"),
    ("WinEventLog:Security", "auth", "event_id", "4735"),
    ("WinEventLog:Security", "auth", "event_id", "4738"),
    ("WinEventLog:Security", "auth", "event_id", "4740"),
];
/// La valeur d'un champ du sac égale-t-elle l'aveu ? Chaîne à l'identique, nombre par sa forme décimale.
fn champ_vaut(x: &serde_json::Value, aveu: &str) -> bool {
    match x {
        serde_json::Value::String(s) => s == aveu,
        serde_json::Value::Number(n) => n.to_string() == aveu,
        _ => false,
    }
}
/// Un événement de (source, catégorie, sac `fields` écrit) PEUT-il porter une adresse distante ? Faux pour
/// ce que `EVENEMENTS_SANS_ADRESSE_PAR_NATURE` nomme et pour ce que `ADRESSE_ABSENTE_SELON_LE_CONTENU`
/// reconnaît dans le sac, vrai sinon (le doute compte : une catégorie inconnue reste comptée).
pub(crate) fn evenement_peut_porter_une_adresse(source: &str, category: &str, fields: Option<&str>) -> bool {
    if EVENEMENTS_SANS_ADRESSE_PAR_NATURE.iter().any(|(s, c)| (*s == "*" || *s == source) && *c == category) {
        return false;
    }
    let mut sac: Option<Option<serde_json::Value>> = None;
    for (s, c, champ, aveu) in ADRESSE_ABSENTE_SELON_LE_CONTENU {
        if source != *s || category != *c {
            continue;
        }
        let v = sac.get_or_insert_with(|| fields.and_then(|f| serde_json::from_str::<serde_json::Value>(f).ok()));
        let lu = v.as_ref().and_then(|v| v.get(*champ));
        if lu.is_some_and(|x| champ_vaut(x, aveu)) {
            return false;
        }
    }
    true
}
/// Compte une ligne ÉCRITE sans adresse source, si sa nature lui permettait d'en porter une.
pub(crate) fn compter_un_evenement_sans_adresse_source(source: &str, category: &str, fields: Option<&str>) {
    if !evenement_peut_porter_une_adresse(source, category, fields) {
        return;
    }
    INGEST_SANS_ADRESSE_SOURCE_TOTAL.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut m) = SOURCES_SANS_ADRESSE.lock() {
        *entree_sous_plafond(&mut m, source, SOURCES_SANS_ADRESSE_PLAFOND) += 1;
    }
    sans_adresse_de_ce_fil::noter(source);
}
/// Le compte d'une source, pour l'inventaire des sources (`None` = jamais comptée depuis le démarrage).
pub(crate) fn sans_adresse_source_de(source: &str) -> Option<u64> {
    SOURCES_SANS_ADRESSE.lock().ok().and_then(|m| m.get(source).copied())
}
/// `P10.7-f` (lot 106) — UN BALAYAGE DE FOND QUI N'A PAS PU LIRE SA LISTE DE TRAVAIL LE DIT, PAR BALAYAGE.
/// Les balayages périodiques (échéances de SLA, escalade des cases en retard, cycle de vie des engagements)
/// lisaient leur liste par `query_map(..).flatten()` : une ligne en erreur — et « no such table » rendu au
/// PREMIER pas sur une connexion au cache de schéma périmé en est une, comme une interruption de budget —
/// disparaissait, et le balayage travaillait sur une liste PLUS COURTE, indiscernable d'une liste complète.
/// La liste est désormais lue EN BLOC ou refusée en bloc : sur une lecture ratée le balayage ne fait RIEN
/// ce tour-ci (le tour suivant relit), et le refus est compté ici, par balayage, avec la dernière cause.
/// Cardinalité fermée : les noms sont des littéraux du code. Depuis le démarrage, jamais persisté.
pub(crate) static TICKS_AVEUGLES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static TICKS_AVEUGLES: std::sync::Mutex<std::collections::BTreeMap<String, (u64, String)>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
/// `P10.31-j` — LES TICKS AVEUGLES PAR TRANSACTION ORPHELINE SUR L'ÉCRIVAIN, SÉPARÉS DES AUTRES. `TICKS_AVEUGLES_TOTAL`
/// mêle toutes les causes (liste de travail non lue, marqueurs refusés, orpheline) ; ce compte-ci ne tient que les tours
/// comptés sous `bilan_de_tick::CAUSE_TRANSACTION_ORPHELINE`, et il est servi sous `/metrics` avec cette cause en
/// étiquette (`plume_scheduler_ticks_aveugles_par_cause_total`). Ensemble FERMÉ d'une valeur : les autres causes de
/// `compter_un_tick_aveugle` sont du texte libre (message du moteur) et ne partent jamais en étiquette ; leur compte est
/// la différence avec le total. Compte du PROCESSUS, ni par tenant ni par environnement : en mode multi-tenant, une
/// étiquette de tenant servirait les identifiants de TOUS les tenants à quiconque lit `/metrics` ou `/api/system/metrics`
/// (lecteur d'un seul tenant), alors que leur liste est réservée au super-administrateur.
pub(crate) static TICKS_AVEUGLES_PAR_TRANSACTION_ORPHELINE_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) fn compter_un_tick_aveugle(balayage: &'static str, cause: &str) {
    TICKS_AVEUGLES_TOTAL.fetch_add(1, Ordering::Relaxed);
    if cause == crate::bilan_de_tick::CAUSE_TRANSACTION_ORPHELINE {
        TICKS_AVEUGLES_PAR_TRANSACTION_ORPHELINE_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    ticks_aveugles_de_ce_fil::noter(balayage, cause);
    eprintln!("{}", phrase_d_un_tick_aveugle(balayage, cause));
    if let Ok(mut m) = TICKS_AVEUGLES.lock() {
        consigner_avec_sa_derniere_cause(&mut m, balayage, cause.to_string());
    }
}
/// `P10.33-h` — LE BALAYAGE DU MARQUEUR `notified` DU DISPATCH (`handlers::notifiers::dispatch_notifications`). Ses refus
/// sont comptés avec les ticks aveugles, sous ce nom, mais par `compter_un_marqueur_de_dispatch_non_ecrit` (sa phrase à
/// lui), jamais par `compter_un_tick_aveugle` : le marqueur est écrit AVANT tout envoi, un marqueur refusé laisse
/// l'alerte à notifier SANS qu'aucun canal ne l'ait reçue, et les alertes suivantes du tour sont traitées.
pub(crate) const BALAYAGE_DU_MARQUEUR_DE_DISPATCH: &str = "dispatch_marqueur";
/// La ligne de journal d'un tick aveugle. `P10.27-z` — la phrase vaut pour TOUTES les causes : une liste non lue comme
/// une transaction orpheline sur l'écrivain (où la liste a pu être lue, mais rien n'est écrit) ; seul le geste de CE
/// balayage est suspendu, pas ses voisins. `P10.33-h` — elle nomme le tenant du tour quand la boucle de fond l'a posé
/// (`nommer_le_tenant_du_tour`) ; le marqueur du dispatch, qui n'est pas un tour sans geste, a sa propre fonction.
pub(crate) fn phrase_d_un_tick_aveugle(balayage: &str, cause: &str) -> String {
    format!("[plume] balayage de fond AVEUGLE ({balayage}){} : aucun geste de ce balayage ce tour-ci : {cause}", mention_du_tenant_du_tour())
}
/// `P10.33-h` — LE MARQUEUR `notified` D'UNE ALERTE QUE LA BASE N'A PAS PRIS (refus, ou écriture sans effet), compté UNE
/// fois par alerte et par tour sous `BALAYAGE_DU_MARQUEUR_DE_DISPATCH` (même ventilation que les ticks aveugles, dernière
/// cause du moteur). Le marqueur est écrit AVANT les envois : rien n'est parti vers aucun canal pour cette alerte, elle
/// reste à notifier et sera retentée au tour suivant (une tentative de marqueur par alerte et par tour, bornée par la
/// file lue) ; les alertes suivantes du tour sont traitées. La ligne nomme l'alerte, le tenant du tour s'il est posé et
/// la cause ; jamais l'hôte, le titre ni un canal.
pub(crate) fn compter_un_marqueur_de_dispatch_non_ecrit(alerte: i64, cause: &str) {
    TICKS_AVEUGLES_TOTAL.fetch_add(1, Ordering::Relaxed);
    ticks_aveugles_de_ce_fil::noter(BALAYAGE_DU_MARQUEUR_DE_DISPATCH, cause);
    eprintln!(
        "[plume] dispatch{} : alerte {alerte} : marqueur `notified` NON ÉCRIT, rien n'est envoyé pour elle ce tour-ci ; \
         elle reste à notifier et sera retentée au tour suivant, les alertes suivantes de ce tour sont traitées : {cause}",
        mention_du_tenant_du_tour()
    );
    if let Ok(mut m) = TICKS_AVEUGLES.lock() {
        consigner_avec_sa_derniere_cause(&mut m, BALAYAGE_DU_MARQUEUR_DE_DISPATCH, cause.to_string());
    }
}
// `P10.33-h` — LE TENANT DU TOUR DE FOND EN COURS SUR CE FIL. Les comptes et les lignes du dispatch et des ticks
// aveugles sont appelés sans tenant (`dispatch_notifications(handle)`) : en mode multi-tenant, « alerte 12 » ou
// « balayage AVEUGLE (dispatch_alerts) » ne disait pas de quelle base. Le parcours des tenants de TOUTES les boucles de
// fond (`state::for_each_active_tenant`, mode multi-tenant) pose le nom pour la durée du corps d'UN tenant
// (`nommer_le_tenant_du_tour`, nom précédent rendu à la sortie, panique comprise) ; les lignes le lisent. Aucun nom
// posé — mode 0 (un seul tenant, `default`, la production actuelle) ou appel hors des boucles : la ligne d'avant, à l'octet.
thread_local! {
    static TENANT_DU_TOUR: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}
/// Le nom posé pour le tour en cours ; lâché, le nom d'avant revient (aucun hors des tours).
#[must_use = "le nom du tenant n'est posé que tant que ce gardien vit"]
pub(crate) struct TenantDuTourNomme(Option<String>);
pub(crate) fn nommer_le_tenant_du_tour(tenant: &str) -> TenantDuTourNomme {
    TenantDuTourNomme(TENANT_DU_TOUR.with(|t| t.borrow_mut().replace(tenant.to_string())))
}
impl Drop for TenantDuTourNomme {
    fn drop(&mut self) {
        let precedent = self.0.take();
        TENANT_DU_TOUR.with(|t| *t.borrow_mut() = precedent);
    }
}
/// « (tenant 'x') » quand un tour l'a posé, rien sinon. Lue aussi par les lignes du tick des rapports planifiés.
pub(crate) fn mention_du_tenant_du_tour() -> String {
    TENANT_DU_TOUR.with(|t| match t.borrow().as_deref() {
        Some(nom) => format!(" (tenant '{nom}')"),
        None => String::new(),
    })
}
/// `P10.20-w` — UN TOUR D'ESCALADE SLA DONT LA BASE A REFUSÉ LE MARQUEUR `escalated` (ou, pour le tick multi-niveau,
/// `P10.33-k` : le marqueur, sa chronologie ou leur transaction), compté UNE fois par tour (pas par dossier) dans la
/// même ventilation que les ticks aveugles, sous `balayage` ; la cause est dite au journal. Ce n'est PAS un tour sans geste :
/// la notification est partie quand même (un SLA réellement dépassé ne se tait pas), seuls le marqueur, la chronologie
/// et le registre manquent — la phrase du journal le dit, au lieu du « aucun geste » de `compter_un_tick_aveugle`.
pub(crate) fn compter_une_escalade_notifiee_non_enregistree(balayage: &'static str, dossiers: usize, cause: &str) {
    TICKS_AVEUGLES_TOTAL.fetch_add(1, Ordering::Relaxed);
    eprintln!("[plume] balayage de fond ({balayage}) : {dossiers} escalade(s) NOTIFIÉE(S) mais NON ENREGISTRÉE(S) (ni marqueur, ni chronologie, ni registre), renvoi au tour suivant : {cause}");
    if let Ok(mut m) = TICKS_AVEUGLES.lock() {
        consigner_avec_sa_derniere_cause(&mut m, balayage, cause.to_string());
    }
}
/// `P10.33-h` (reste du dispatch) — UN ENVOI D'ALERTE QU'UN CANAL N'A PAS PRIS, COMPTÉ PAR GENRE DE CANAL. Le dispatch
/// jetait le verdict de chaque canal (`let _ =` sur l'écriture du lookup comme sur `notify_send`) puis marquait l'alerte
/// notifiée : un envoi refusé (garde d'URL, configuration incomplète, curl en échec, genre inconnu, lookup refusé par la
/// base) ne laissait aucune trace. Décision par défaut (politique de renvoi NON décidée, `notify_send` est irréversible
/// côté PagerDuty/SMS) : AVOUER sans renvoyer ni changer le sens du marqueur `notified`. Cardinalité FERMÉE : `genre` est
/// un littéral du code (un genre libre tombe sous un seul nom). La ligne de journal porte l'identifiant de l'alerte, celui
/// du canal, le genre et la cause ; JAMAIS l'URL, la configuration, le titre, le détail ni l'hôte. Depuis le démarrage,
/// jamais persisté.
pub(crate) static ENVOIS_D_ALERTE_REFUSES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static ENVOIS_D_ALERTE_REFUSES: std::sync::Mutex<std::collections::BTreeMap<String, (u64, String)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
pub(crate) fn compter_un_envoi_d_alerte_refuse(alerte: i64, canal: i64, genre: &'static str, cause: &str) {
    ENVOIS_D_ALERTE_REFUSES_TOTAL.fetch_add(1, Ordering::Relaxed);
    eprintln!("[plume] dispatch{} : alerte {alerte} : envoi NON PRIS par le canal {canal} (genre {genre}), aucun renvoi : {cause}", mention_du_tenant_du_tour());
    if let Ok(mut m) = ENVOIS_D_ALERTE_REFUSES.lock() {
        consigner_avec_sa_derniere_cause(&mut m, genre, cause.to_string());
    }
}
/// `P10.33-h` — UNE ALERTE DONT AUCUN DES CANAUX VISÉS N'A PRIS L'ENVOI, comptée UNE fois par alerte (pas par canal) :
/// c'est l'alerte de détection qui n'a été remise nulle part. Une alerte qu'au moins un canal a prise n'y entre pas
/// (ses refus restent comptés par genre) ; une alerte sans canal visé (silencée, sous le seuil de tous) non plus.
pub(crate) static ALERTES_SANS_AUCUN_ENVOI_PRIS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) fn compter_une_alerte_sans_aucun_envoi_pris(alerte: i64, canaux_vises: usize) {
    ALERTES_SANS_AUCUN_ENVOI_PRIS_TOTAL.fetch_add(1, Ordering::Relaxed);
    eprintln!("[plume] dispatch{} : alerte {alerte} : AUCUN des {canaux_vises} canal(aux) visé(s) n'a pris l'envoi, alerte remise nulle part ; aucun renvoi n'est tenté (politique non décidée)", mention_du_tenant_du_tour());
}
/// `P10.33-h` — UNE ALERTE QU'AUCUN CANAL NE VISAIT (non silencée), comptée UNE fois par alerte, par raison FERMÉE :
/// aucun canal activé, aucun canal routé par les politiques, ou des canaux routés tous au-dessus de sa sévérité. Avant,
/// elle n'entrait dans aucun compte : `compter_une_alerte_sans_aucun_envoi_pris` exige au moins un canal visé, et
/// l'alerte était marquée notifiée sans trace. Une alerte silencée n'y entre pas (sourdine décidée par un humain).
/// Pas de ligne de journal : sans canal configuré, chaque alerte y passerait ; le compte suffit. Depuis le démarrage,
/// jamais persisté.
pub(crate) const RAISON_AUCUN_CANAL_ACTIF: &str = "aucun_canal_actif";
pub(crate) const RAISON_AUCUN_CANAL_ROUTE: &str = "aucun_canal_route";
pub(crate) const RAISON_SOUS_LE_SEUIL_DE_TOUS: &str = "sous_le_seuil_de_tous";
pub(crate) static ALERTES_HORS_DE_TOUT_CANAL_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static ALERTES_HORS_DE_TOUT_CANAL: std::sync::Mutex<std::collections::BTreeMap<String, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
pub(crate) fn compter_une_alerte_hors_de_tout_canal(raison: &'static str) {
    ALERTES_HORS_DE_TOUT_CANAL_TOTAL.fetch_add(1, Ordering::Relaxed);
    *ALERTES_HORS_DE_TOUT_CANAL.lock().unwrap_or_else(|e| e.into_inner()).entry(raison.to_string()).or_insert(0) += 1;
}
/// `P10.32-x` — LA SENTINELLE DES RÈGLES ÉTEINTES EN DÉFAUT, comptée par genre. Quand une règle simple est abandonnée,
/// `run_due_rules` la consigne (`detection_aveugle::issue_de_consigner_abandon`) pour qu'au seuil une alerte de cécité
/// dise que cette détection est éteinte. Si le compte n'est pas écrit, pas relu, ou si l'alerte de cécité n'est pas
/// écrite au seuil, la détection est éteinte ET la sentinelle qui devait le dire aussi : l'issue était jetée
/// (`let _ =`), la seule trace était au journal. Genres FERMÉS (`detection_aveugle::DEFAUT_*`) ; aucune cause du moteur
/// ici (elle est au journal, avec la règle). Depuis le démarrage, jamais persisté.
pub(crate) static DEFAUTS_DE_LA_SENTINELLE_DE_CECITE_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static DEFAUTS_DE_LA_SENTINELLE_DE_CECITE: std::sync::Mutex<std::collections::BTreeMap<String, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
pub(crate) fn compter_les_defauts_de_la_sentinelle_de_cecite(genres: impl IntoIterator<Item = &'static str>) {
    for genre in genres {
        DEFAUTS_DE_LA_SENTINELLE_DE_CECITE_TOTAL.fetch_add(1, Ordering::Relaxed);
        *DEFAUTS_DE_LA_SENTINELLE_DE_CECITE.lock().unwrap_or_else(|e| e.into_inner()).entry(genre.to_string()).or_insert(0) += 1;
    }
}
/// Le compte d'un genre de défaut de la sentinelle (0 = aucun depuis le démarrage). Lu par les témoins seulement : la
/// production sert la table entière par `gather_json`.
#[cfg(test)]
pub(crate) fn defaut_de_la_sentinelle_de_cecite_de(genre: &str) -> u64 {
    DEFAUTS_DE_LA_SENTINELLE_DE_CECITE.lock().unwrap_or_else(|e| e.into_inner()).get(genre).copied().unwrap_or(0)
}
/// Le compte et la dernière cause d'un genre de canal (`None` = aucun refus depuis le démarrage). Lu par les témoins
/// seulement : la production sert la table entière par `gather_json`.
#[cfg(test)]
pub(crate) fn envoi_d_alerte_refuse_de(genre: &str) -> Option<(u64, String)> {
    ENVOIS_D_ALERTE_REFUSES.lock().ok().and_then(|m| m.get(genre).cloned())
}
/// `P10.31-j` — CE QUE LA SURFACE SERT COMME DERNIÈRE CAUSE D'UN TICK AVEUGLE. La ventilation `TICKS_AVEUGLES` est un
/// état du PROCESSUS, servie à tout lecteur authentifié quel que soit son rôle et son tenant (`scheduler.ticks_aveugles`
/// de `/api/system/metrics`, paquet de diagnostic) ; ses causes viennent pour la plupart du texte d'une erreur du moteur
/// (`e.to_string()` aux sites des balayages, de la liste des tenants actifs, des marqueurs du dispatch et des escalades),
/// qui peut nommer une table, une colonne ou un fragment de requête de la base d'un autre tenant. Une cause de l'ensemble
/// fermé `mesure_environnement::CAUSES` est servie telle quelle ; toute autre l'est par cette phrase fixe. Le texte
/// entier reste au journal du démon, écrit par chaque site à chaque tick aveugle (`phrase_d_un_tick_aveugle` et ses
/// sœurs, une ligne par tick, jamais par lecteur), et dans la ventilation interne, que lit `tick_aveugle_de`.
pub(crate) const CAUSE_AU_SEUL_JOURNAL: &str = "cause au seul journal du démon";
pub(crate) fn cause_servie_d_un_tick_aveugle(cause: &str) -> &str {
    derniere_cause_servie(cause)
}
/// `P10.31-j` — LA MÊME RÈGLE POUR TOUTE VENTILATION DE PROCESSUS SERVIE AVEC SA DERNIÈRE CAUSE : événements d'accès non
/// écrits, traces d'accès opérateur non écrites, envois d'alerte non pris (`gather_json`, et le détail du composant
/// `detection` par `ventilation_a_avouer`). Leurs causes viennent du texte d'une erreur du moteur ou d'une phrase du site,
/// écrites en entier sur la ligne de journal de chaque occurrence (`compter_un_evenement_d_acces_non_ecrit`,
/// `compter_un_acces_operateur_non_trace`, `compter_un_envoi_d_alerte_refuse`) ; la ventilation interne les garde.
pub(crate) fn derniere_cause_servie(cause: &str) -> &str {
    if mesure_environnement::CAUSES.contains(&cause) {
        cause
    } else {
        CAUSE_AU_SEUL_JOURNAL
    }
}
/// La ventilation `(n, dernière cause)` telle qu'elle est servie : chaque cause par `derniere_cause_servie`.
fn ventilation_servie(m: &std::sync::Mutex<std::collections::BTreeMap<String, (u64, String)>>) -> serde_json::Map<String, Value> {
    m.lock()
        .map(|m| {
            m.iter()
                .map(|(k, (n, c))| {
                    let c = derniere_cause_servie(c);
                    (k.clone(), json!({ "n": n, "derniere_cause": c }))
                })
                .collect()
        })
        .unwrap_or_default()
}
/// Le compte et la dernière cause d'un balayage (`None` = jamais aveugle depuis le démarrage). La cause est le texte
/// ENTIER du site (celui du journal) ; la surface sert `cause_servie_d_un_tick_aveugle` de ce texte.
pub(crate) fn tick_aveugle_de(balayage: &str) -> Option<(u64, String)> {
    TICKS_AVEUGLES.lock().ok().and_then(|m| m.get(balayage).cloned())
}
/// `P10.20-z` — UN ÉVÉNEMENT D'ACCÈS AUTO-INGÉRÉ QUE LA BASE N'A PAS PRIS, COMPTÉ PAR GENRE. Les échecs
/// d'authentification, les verrouillages et les refus d'autorisation sont écrits DIRECTEMENT dans `event`
/// par le démon (`auth::ingest_auth_event`, `auth::ingest_authz_denied`) : c'est la matière première de
/// la détection de force brute et de reconnaissance. Leur `INSERT` était avalé — une base qui refuse
/// l'écriture rendait la détection aveugle à ses propres attaques sans qu'aucun compteur ne bouge.
/// Cardinalité FERMÉE (les genres sont des littéraux du code) ; la dernière cause est celle du moteur,
/// jamais un compte ni une adresse. Depuis le démarrage, jamais persisté.
pub(crate) static EVENEMENTS_D_ACCES_NON_ECRITS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static EVENEMENTS_D_ACCES_NON_ECRITS: std::sync::Mutex<std::collections::BTreeMap<String, (u64, String)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
/// `P10.21-n` — L'HORODATAGE (unix s) DE LA DERNIÈRE PERTE, posé par `compter_un_evenement_d_acces_non_ecrit`
/// seulement (0 = aucune). C'est ce qui BORNE l'aveu sur le voyant de détection : sans lui, un incident
/// unique le jaunirait jusqu'au redémarrage (voir `FENETRE_D_AVEU_DES_PERTES_D_ACCES_S`).
pub(crate) static EVENEMENTS_D_ACCES_DERNIERE_PERTE_TS: AtomicI64 = AtomicI64::new(0);
pub(crate) fn compter_un_evenement_d_acces_non_ecrit(genre: &'static str, cause: &str) {
    EVENEMENTS_D_ACCES_NON_ECRITS_TOTAL.fetch_add(1, Ordering::Relaxed);
    EVENEMENTS_D_ACCES_DERNIERE_PERTE_TS.store(now(), Ordering::Relaxed);
    eprintln!("[plume] événement d'accès '{genre}' NON écrit : la détection ne le verra pas : {cause}");
    if let Ok(mut m) = EVENEMENTS_D_ACCES_NON_ECRITS.lock() {
        let e = m.entry(genre.to_string()).or_insert((0, String::new()));
        e.0 += 1;
        e.1 = cause.to_string();
    }
}
/// Le compte et la dernière cause d'un genre (`None` = aucune perte depuis le démarrage). Lu par les
/// témoins seulement : la production sert la table entière par `gather_json`.
#[cfg(test)]
pub(crate) fn evenement_d_acces_non_ecrit_de(genre: &str) -> Option<(u64, String)> {
    EVENEMENTS_D_ACCES_NON_ECRITS.lock().ok().and_then(|m| m.get(genre).cloned())
}
/// `P10.21-g` — UN ACCÈS OPÉRATEUR CROSS-TENANT DONT UNE TRACE N'A PAS ÉTÉ ÉCRITE, COMPTÉ PAR TRACE. Le
/// voisin de `evenements_d_acces_non_ecrits`, et pas le même compteur : ce qui est perdu n'est pas la
/// matière d'une détection mais la preuve qu'un super-admin a lu ou écrit les données d'un tenant — le
/// maillon du journal de contrôle, ou l'événement que le tenant visité voit dans sa propre base (vocabulaire
/// FERMÉ, `rbac::TRACE_OPERATEUR_*`). `P10.21-p` : l'accès n'est servi que si l'AUTRE trace est écrite ;
/// quand aucune ne l'est, le garde d'authentification le refuse — les deux pertes restent comptées ici.
/// La dernière cause est celle du moteur, jamais un compte ni un tenant. Depuis le démarrage, jamais
/// persisté.
pub(crate) static ACCES_OPERATEUR_NON_TRACES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static ACCES_OPERATEUR_NON_TRACES: std::sync::Mutex<std::collections::BTreeMap<String, (u64, String)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
/// `P10.21-n` — l'horodatage (unix s) de la dernière trace opérateur perdue (0 = aucune) : même borne
/// d'aveu que `EVENEMENTS_D_ACCES_DERNIERE_PERTE_TS`.
pub(crate) static ACCES_OPERATEUR_DERNIERE_PERTE_TS: AtomicI64 = AtomicI64::new(0);
pub(crate) fn compter_un_acces_operateur_non_trace(trace: &'static str, cause: &str) {
    ACCES_OPERATEUR_NON_TRACES_TOTAL.fetch_add(1, Ordering::Relaxed);
    ACCES_OPERATEUR_DERNIERE_PERTE_TS.store(now(), Ordering::Relaxed);
    // `P10.21-p` — l'accès passe si l'AUTRE trace est écrite ; si aucune ne l'est, le garde le refuse.
    eprintln!("[plume] accès opérateur cross-tenant SANS sa trace '{trace}' (l'accès n'est servi que si l'autre trace est écrite) : {cause}");
    if let Ok(mut m) = ACCES_OPERATEUR_NON_TRACES.lock() {
        let e = m.entry(trace.to_string()).or_insert((0, String::new()));
        e.0 += 1;
        e.1 = cause.to_string();
    }
}
/// Le compte et la dernière cause d'une trace (`None` = aucune perte depuis le démarrage). Lu par les
/// témoins seulement : la production sert la table entière par `gather_json`.
#[cfg(test)]
pub(crate) fn acces_operateur_non_trace_de(trace: &str) -> Option<(u64, String)> {
    ACCES_OPERATEUR_NON_TRACES.lock().ok().and_then(|m| m.get(trace).cloned())
}
/// `P3.10-a` — LIGNES D'EN-TÊTE D'UN EXPORT CSV rencontrées par une étape `csv` d'un parseur déclaratif : reconnues
/// (cellules == colonnes déclarées), laissées SANS capture, et comptées ici. Un exploitant qui voit ce compte
/// monter à chaque envoi sait que son export inclut l'en-tête et que la ligne est stockée telle quelle, non enrichie.
pub(crate) static INGEST_EN_TETES_CSV_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) fn compter_une_ligne_d_en_tete_csv() {
    INGEST_EN_TETES_CSV_TOTAL.fetch_add(1, Ordering::Relaxed);
}
/// P4.1-p — un compteur PAR RAISON d'ACK-DROP Pub/Sub. Pourquoi pas un seul total : `push_zero_map_total`
/// était incrémenté aussi bien par un `field_map` mal configuré que par une bombe gzip. L'exploitant qui le
/// voyait grimper allait donc inspecter son mapping alors que la cause pouvait être une TAILLE. Un compteur
/// qui NOMME mal ce qu'il compte oriente l'enquête à côté ; il vaut à peine mieux que pas de compteur.
///
/// La longueur est VÉRIFIÉE À LA COMPILATION contre `AckDrop::TOUTES` (assertion sous la déclaration de
/// l'énumération, ingest/pubsub.rs) : une raison ajoutée demain sans sa case NE COMPILE PAS.
pub(crate) static PUBSUB_ACKDROP: [AtomicU64; 5] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
/// `S31` — LES BARRIÈRES DE DURABILITÉ DU SPOOL, COMPTÉES. Une publication de spool durable prend DEUX
/// barrières : `fsync` du fichier temporaire AVANT le renommage, `fsync` du répertoire APRÈS. Ces trois
/// compteurs sont le SEUL témoin d'exploitation des QUATRE surfaces dont le corps de réponse appartient
/// à un contrat étranger (Splunk HEC, OTLP, Firehose, Pub/Sub) et ne peut donc pas porter de champ
/// `durable` : sur celles-là, `plume_spool_barriere_echec_total` qui grimpe est la seule façon de voir
/// qu'un 2xx a cessé d'être adossé à une barrière.
///
/// CE QU'ILS NE PROUVENT PAS : la survie à une coupure d'alimentation. Ils comptent des appels rendus
/// sans erreur par le noyau, pas des octets retrouvés après un redémarrage brutal.
pub(crate) static SPOOL_BARRIERE_FICHIER_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Barrières de RÉPERTOIRE prises (rendent durable l'ENTRÉE créée par le renommage).
pub(crate) static SPOOL_BARRIERE_REPERTOIRE_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Barrières REFUSÉES par le noyau. Une barrière de FICHIER refusée fait échouer la publication
/// (l'émetteur garde sa copie). Une barrière de RÉPERTOIRE refusée laisse le lot publié mais NON
/// durable : la réponse reste un succès (l'échouer ferait réémettre, donc DOUBLER le lot) et ce
/// compteur est ce qui le dit.
pub(crate) static SPOOL_BARRIERE_ECHEC_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Recherches interactives (query/search) servies.
pub(crate) static SEARCH_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Ticks du scheduler de règles + horodatage (unix s) du dernier tick — santé « détection ».
pub(crate) static SCHED_RULE_TICKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCHED_RULE_LAST_TS: AtomicI64 = AtomicI64::new(0);
/// Ticks de rollup + horodatage (unix s) du dernier tick — santé « rollups ».
pub(crate) static SCHED_ROLLUP_TICKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SCHED_ROLLUP_LAST_TS: AtomicI64 = AtomicI64::new(0);
/// Horodatage (unix s) de démarrage du process — posé une fois au boot (process_start_time_seconds).
pub(crate) static START_TS: AtomicI64 = AtomicI64::new(0);
/// READINESS (k8s /readyz) : passe à true APRÈS migrate + bind (port écoute). Lu par le handler readyz.
pub(crate) static READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Réservoir borné des dernières latences de recherche (ms) pour p50/p95. Petit (cap 512) : lock trivial,
/// aucune allocation par point après remplissage. Jamais un vecteur de fuite (que des durées).
static SEARCH_LAT: std::sync::OnceLock<Mutex<std::collections::VecDeque<u32>>> = std::sync::OnceLock::new();
pub(crate) const SEARCH_LAT_CAP: usize = 512;
fn search_lat() -> &'static Mutex<std::collections::VecDeque<u32>> {
    SEARCH_LAT.get_or_init(|| Mutex::new(std::collections::VecDeque::with_capacity(SEARCH_LAT_CAP)))
}

/// Enregistre une latence de recherche (ms) : compteur + réservoir borné (évince le plus ancien).
pub(crate) fn record_search(ms: u32) {
    SEARCH_TOTAL.fetch_add(1, Ordering::Relaxed);
    let mut q = search_lat().lock();
    if q.len() >= SEARCH_LAT_CAP {
        q.pop_front();
    }
    q.push_back(ms);
}

/// GARDE-CHRONO (RAII) : posé en tête des handlers query/search (`let _t = search_timer();`), il enregistre
/// la latence à la SORTIE (Drop) quel que soit le chemin de retour. Coût nul hors ces deux handlers.
pub(crate) struct SearchTimer(Instant);
pub(crate) fn search_timer() -> SearchTimer {
    SearchTimer(Instant::now())
}
impl Drop for SearchTimer {
    fn drop(&mut self) {
        record_search(self.0.elapsed().as_millis().min(u32::MAX as u128) as u32);
    }
}

/// Quantile (nearest-rank) d'un échantillon TRIÉ. Vide -> None.
fn quantile_sorted(sorted: &[u32], q: f64) -> Option<u32> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    Some(sorted[rank - 1])
}

/// (p50, p95, count) des latences de recherche observées. count=0 -> (0,0,0).
pub(crate) fn search_quantiles() -> (u32, u32, usize) {
    let q = search_lat().lock();
    if q.is_empty() {
        return (0, 0, 0);
    }
    let mut v: Vec<u32> = q.iter().copied().collect();
    v.sort_unstable();
    (quantile_sorted(&v, 0.50).unwrap_or(0), quantile_sorted(&v, 0.95).unwrap_or(0), v.len())
}

// ---------- lectures d'environnement — cheap, sans scan, et JAMAIS un zéro faute de savoir ----------
// S32 — les trois lectures ci-dessous rendaient la valeur la plus RASSURANTE quand elles échouaient :
// `unwrap_or((0.0, 0))` sur `/proc/self`, `Err(_) => 0` sur le répertoire de spool, `unwrap_or(0)` sur
// la taille de la base. Un tableau de bord y voyait « processus au repos », « file vide », « base
// vide » — c'est-à-dire « rien à signaler » — précisément quand la mesure avait disparu. Elles sont
// désormais TYPÉES (`mesure_environnement::Mesure`) et paramétrées sur leurs chemins, donc exerçables
// sans dépendre de l'hôte. Ce module ne fait plus que les APPELER et décider de leur PUBLICATION.

/// (temps processeur cumulé, mémoire résidente) du processus. `Illisible` quand `/proc` ne répond pas
/// ou que sa forme n'est pas comprise — jamais `(0, 0)`.
///
/// `P10.31-j` — la mesure est SERVIE (`process` des métriques, paquet de diagnostic) à tout lecteur : son aveu porte la
/// classe de cause et une phrase fixe, jamais le chemin lu ni le texte du système, qui partent au journal une fois tant
/// que la même cause dure (la mesure est relue à chaque lecture ; mémo du processus, la mesure l'est aussi).
pub(crate) fn proc_self_cpu_rss() -> mesure_environnement::Mesure<(f64, u64)> {
    static AU_JOURNAL: crate::bilan_de_tick::DetailAuJournal = crate::bilan_de_tick::DetailAuJournal::neuf();
    detail_au_journal(
        cpu_rss_du_processus(),
        &AU_JOURNAL,
        "mesure processeur et mémoire du processus",
        "mesure processeur et mémoire du processus non lue",
    )
}

#[cfg(not(test))]
fn cpu_rss_du_processus() -> mesure_environnement::Mesure<(f64, u64)> {
    mesure_environnement::cpu_rss()
}

/// TÉMOINS SEULEMENT — `PLUME_TEMOIN_RACINE_PROC` remplace la racine `/proc` (un témoin y fabrique ou y retire
/// `self/stat` et `self/statm`, avec des constantes d'hôte fixes) ; absente, la mesure réelle.
#[cfg(test)]
fn cpu_rss_du_processus() -> mesure_environnement::Mesure<(f64, u64)> {
    match std::env::var_os("PLUME_TEMOIN_RACINE_PROC") {
        Some(racine) => mesure_environnement::cpu_rss_depuis(std::path::Path::new(&racine), 100.0, 4096),
        None => mesure_environnement::cpu_rss(),
    }
}

/// `P10.31-j` — L'IDENTITÉ DE L'HÔTE, TELLE QUE LES MÉTRIQUES LA SERVENT : son verdict et sa cause, et à la place du
/// chemin lu et du texte du système une phrase fixe ; le détail part au journal une fois tant que la même cause dure.
pub(crate) fn identite_hote_servie() -> mesure_environnement::Mesure<String> {
    static AU_JOURNAL: crate::bilan_de_tick::DetailAuJournal = crate::bilan_de_tick::DetailAuJournal::neuf();
    detail_au_journal(identite_hote_lue(), &AU_JOURNAL, "identité de l'hôte", "identité de l'hôte non lue")
}

#[cfg(not(test))]
fn identite_hote_lue() -> mesure_environnement::Mesure<String> {
    crate::maintenance::identite_hote()
}

/// TÉMOINS SEULEMENT — `PLUME_TEMOIN_FICHIER_HOTE` remplace `/etc/hostname`, sans variable de repli ; absente, la lecture
/// réelle.
#[cfg(test)]
fn identite_hote_lue() -> mesure_environnement::Mesure<String> {
    match std::env::var_os("PLUME_TEMOIN_FICHIER_HOTE") {
        Some(fichier) => mesure_environnement::identite_hote_depuis(std::path::Path::new(&fichier), None),
        None => crate::maintenance::identite_hote(),
    }
}

/// Nombre de fichiers en attente dans le spool (profondeur de file d'ingest). `Illisible` quand le
/// répertoire est absent ou que son parcours s'interrompt — un répertoire disparu N'EST PAS une file
/// vide.
///
/// `P10.31-j` — la mesure est SERVIE (`ingest.queue_depth_*` des métriques, composant `ingest` de la santé, paquet de
/// diagnostic) à tout lecteur : son aveu porte la classe de cause et une phrase fixe, jamais le chemin du spool ni le
/// texte du système, qui partent au journal une fois tant que la même cause dure (la mesure est relue à chaque lecture).
pub(crate) fn spool_queue_depth(spool: &str) -> mesure_environnement::Mesure<u64> {
    static AU_JOURNAL: crate::bilan_de_tick::DetailAuJournal = crate::bilan_de_tick::DetailAuJournal::neuf();
    detail_au_journal(
        mesure_environnement::profondeur_file_depuis(std::path::Path::new(spool)),
        &AU_JOURNAL,
        "file d'ingest",
        "file d'ingest : répertoire du spool non lu",
    )
}

/// `P10.31-j` — UNE MESURE SERVIE DONT L'AVEU PORTAIT UN CHEMIN ET LE TEXTE DU SYSTÈME : lue, elle passe telle quelle et
/// la panne suivante sera dite ; illisible, le détail part au journal sous `sujet` (une fois par cause) et l'aveu servi
/// garde sa cause et prend la phrase fixe `publie`.
fn detail_au_journal<T>(
    mesure: mesure_environnement::Mesure<T>,
    au_journal: &crate::bilan_de_tick::DetailAuJournal,
    sujet: &str,
    publie: &str,
) -> mesure_environnement::Mesure<T> {
    match mesure {
        mesure_environnement::Mesure::Illisible { cause, detail } => {
            au_journal.dire(&format!("{sujet} : {detail}"));
            mesure_environnement::Mesure::Illisible {
                cause,
                detail: format!("{publie} ({})", crate::bilan_de_tick::TEXTE_DU_SYSTEME_AU_JOURNAL),
            }
        }
        lue => {
            au_journal.oublier();
            lue
        }
    }
}

/// `P10.31-j` — LA MÊME RÈGLE POUR UNE MESURE LUE SUR LA BASE DU LECTEUR (le tenant de la requête en mode multi-tenant) :
/// le détail part au journal sous `sujet`, une fois par cause ET PAR BASE, la ligne nomme la base ; l'aveu servi garde sa
/// cause et prend la phrase fixe `publie`, suivie de `renvoi` (ce qui est au journal). Lue, la mesure passe telle quelle
/// et seule la panne de CETTE base est oubliée.
fn detail_au_journal_par_base<T>(
    mesure: mesure_environnement::Mesure<T>,
    au_journal: &crate::bilan_de_tick::DetailAuJournalParBase,
    base: &str,
    sujet: &str,
    publie: &str,
    renvoi: &str,
) -> mesure_environnement::Mesure<T> {
    match mesure {
        mesure_environnement::Mesure::Illisible { cause, detail } => {
            au_journal.dire(base, &format!("{sujet} de la base {base} : {detail}"));
            mesure_environnement::Mesure::Illisible { cause, detail: format!("{publie} ({renvoi})") }
        }
        lue => {
            au_journal.oublier(base);
            lue
        }
    }
}

/// `P4.1-v` — LES LOTS ÉCARTÉS, ET COMBIEN ILS SONT. Distinct de la profondeur de file : celle-ci dit
/// combien ATTENDENT leur tour, celui-ci dit combien ont QUITTÉ la file sans jamais entrer en base.
/// Le compte des abandons du DERNIER PASSAGE ne les couvre pas — il retombe à zéro dès la passe
/// suivante, et un lot écarté ne revient jamais de lui-même. Répertoire absent = vrai zéro.
/// `P10.31-j` — servie comme la profondeur de file : aveu sans chemin ni texte du système, détail au journal.
pub(crate) fn spool_quarantine_depth(spool: &str) -> mesure_environnement::Mesure<u64> {
    static AU_JOURNAL: crate::bilan_de_tick::DetailAuJournal = crate::bilan_de_tick::DetailAuJournal::neuf();
    detail_au_journal(
        mesure_environnement::profondeur_quarantaine_depuis(std::path::Path::new(&crate::state::repertoire_de_quarantaine(
            spool,
        ))),
        &AU_JOURNAL,
        "quarantaine du spool",
        "quarantaine du spool non lue",
    )
}

/// Taille de la base (fichier principal + journal d'écriture) en octets — `stat` seulement, jamais un
/// `COUNT(*)`. Le journal ABSENT vaut zéro (c'est un vrai zéro) ; le fichier principal injoignable
/// rend `Illisible`.
///
/// `P10.31-j` — servie (`store.db_size_bytes_*` de la santé, `db.size_bytes_*` des métriques, paquet de diagnostic) : son
/// aveu porte la classe et une phrase fixe, jamais le chemin de la base (qui nomme le répertoire du tenant en mode
/// multi-tenant) ni le texte du système ; le détail part au journal une fois par cause et par base.
pub(crate) fn db_size_bytes(db_path: &str) -> mesure_environnement::Mesure<u64> {
    static AU_JOURNAL: crate::bilan_de_tick::DetailAuJournalParBase = crate::bilan_de_tick::DetailAuJournalParBase::neuf();
    detail_au_journal_par_base(
        mesure_environnement::taille_base_depuis(std::path::Path::new(db_path)),
        &AU_JOURNAL,
        db_path,
        "taille",
        "taille de la base non lue",
        crate::bilan_de_tick::TEXTE_DU_SYSTEME_AU_JOURNAL,
    )
}

// ---------- santé par composant (R/J/V) ----------
/// État santé d'un composant : "green" (V) / "yellow" (J) / "red" (R) / "idle" (inactif = non déployé, sain).
/// `score` = 1.0 / 0.5 / 0.0 / 1.0 -> jauge Prometheus `plume_component_up`.
pub(crate) fn health_score(state: &str) -> f64 {
    match state {
        "green" | "idle" => 1.0,
        "yellow" => 0.5,
        _ => 0.0,
    }
}

/// SNAPSHOT complet des composants (ingest / détection / rollups / store / forwarder / restauration) sous forme de valeurs
/// JSON {component, state, detail, ...}. Lecture SEULE, sur PETITES tables (rollup/alert/destination) +
/// atomics + statvfs : jamais un scan de `event`. Appelé par /metrics, /api/system/health et le diag-bundle.
pub(crate) fn component_health(conn: &Connection, spool: &str, db_path: &str, disk_warn_pct: u8) -> Vec<Value> {
    component_health_avec_pertes(
        conn,
        spool,
        db_path,
        disk_warn_pct,
        FraicheurDesTicks::du_processus(),
        &PertesDAcces::du_processus(),
    )
}

/// LA FRAÎCHEUR DES DEUX BOUCLES DE FOND, TELLE QU'ELLE ENTRE DANS LA SURFACE D'ÉTAT.
///
/// `P11.24-e` — POURQUOI CE TYPE EXISTE, ET CE QU'IL RETIRE. Les deux horodatages sont des
/// atomiques de PROCESSUS : la boucle de fond les pose, la surface d'état les lit. Sous
/// `cargo test`, les deux vivent dans le MÊME processus que tous les témoins, et un témoin qui
/// voulait un tick ANCIEN devait l'écrire dans l'atomique commune, puis appeler la surface. Entre
/// les deux, n'importe quel autre témoin du binaire pouvait y écrire `maintenant` — et le verdict
/// du premier basculait. MESURÉ le 2026-09-01 : le portail de déploiement a rougi sur
/// « tick règles ancien -> détection non verte (green) » ; rejoué SEUL, il passe.
///
/// LE MÉCANISME N'ÉTAIT PAS UN SEUIL D'ÂGE FRANCHI SOUS LA CHARGE. L'écart posé par le témoin
/// était de MILLE secondes contre un plafond de cent vingt : il aurait fallu que l'ordonnanceur
/// lui vole huit cent quatre-vingts secondes entre l'écriture et la lecture. Ce qui bascule le
/// verdict, c'est une AUTRE écriture, pas un retard.
///
/// CE QUE CE TYPE CHANGE : la surface d'état ne lit plus l'ambiant elle-même. Elle reçoit une
/// fraîcheur, et le seul site qui la dérive du processus est `du_processus`. Un témoin INJECTE
/// donc la sienne et ne partage plus rien avec personne. La production, elle, ne voit aucune
/// différence : `component_health` compose exactement les deux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FraicheurDesTicks {
    /// Horodatage unix du dernier tick du planificateur de règles (0 = jamais tické).
    pub(crate) regles: i64,
    /// Horodatage unix du dernier tick de la boucle de rollup (0 = jamais tické).
    pub(crate) rollups: i64,
}

impl FraicheurDesTicks {
    /// CE QUE LE PROCESSUS A VU — le SEUL site qui lit les deux atomiques pour la surface d'état.
    pub(crate) fn du_processus() -> Self {
        Self {
            regles: SCHED_RULE_LAST_TS.load(Ordering::Relaxed),
            rollups: SCHED_ROLLUP_LAST_TS.load(Ordering::Relaxed),
        }
    }
}

/// `P10.21-n` — CE QUE LE PROCESSUS A PERDU D'ÉVÉNEMENTS D'ACCÈS, TEL QUE CELA ENTRE DANS LA SURFACE D'ÉTAT.
///
/// Les échecs d'authentification, verrouillages et refus d'autorisation sont écrits par le démon
/// DANS `event` : c'est la matière de la détection de force brute. Quand la base refuse l'écriture,
/// `compter_un_evenement_d_acces_non_ecrit` le compte — mais ce compte ne vivait que dans `/metrics`
/// et `/api/system/metrics` : le voyant « détection » restait VERT pendant qu'elle était aveugle à ses
/// propres attaques. Même figure pour la trace d'un accès opérateur cross-tenant (`P10.21-g`).
///
/// POURQUOI UN INSTANTANÉ INJECTÉ (leçon `P11.24-e`, voir `FraicheurDesTicks`) : ces compteurs sont des
/// grandeurs de PROCESSUS, partagées par tous les témoins du binaire de test. La surface d'état ne les
/// lit donc pas elle-même ; un seul site les dérive du processus (`du_processus`), un témoin injecte
/// le sien.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PertesDAcces {
    /// Événements d'accès non écrits, par genre : (compte depuis le démarrage, dernière cause du moteur).
    pub(crate) evenements: std::collections::BTreeMap<String, (u64, String)>,
    /// Le TOTAL atomique des événements perdus (`EVENEMENTS_D_ACCES_NON_ECRITS_TOTAL`), celui que sert
    /// `/metrics`. Il fait foi quand il dépasse la somme de la ventilation : une table dont le verrou a
    /// été empoisonné cesse d'être tenue par le compteur, le total non — l'écart s'avoue « non ventilé ».
    pub(crate) total_evenements: u64,
    /// Horodatage unix de la dernière perte d'événement d'accès (0 = aucune).
    pub(crate) derniere_perte_evenement: i64,
    /// Traces d'accès opérateur cross-tenant non écrites, par trace : (compte, dernière cause).
    pub(crate) traces_operateur: std::collections::BTreeMap<String, (u64, String)>,
    /// Le TOTAL atomique des traces perdues (`ACCES_OPERATEUR_NON_TRACES_TOTAL`) — même rôle que
    /// `total_evenements`.
    pub(crate) total_traces: u64,
    /// Horodatage unix de la dernière trace opérateur perdue (0 = aucune).
    pub(crate) derniere_perte_trace: i64,
}

/// `P10.21-n` — LA DURÉE DE L'AVEU : vingt-quatre heures après la DERNIÈRE perte. Un cumul depuis le
/// démarrage jaunirait le voyant jusqu'au redémarrage pour un incident unique (un voyant toujours
/// jaune ne se regarde plus) ; une fenêtre plus courte qu'une journée échapperait à une relecture
/// quotidienne. Passé ce délai sans nouvelle perte, le voyant revient à ce que le reste dit, et le
/// compte cumulé reste servi par `/metrics` (`plume_ingest_evenements_d_acces_non_ecrits_total`,
/// `plume_acces_operateur_non_traces_total`) et `/api/system/metrics`.
pub(crate) const FENETRE_D_AVEU_DES_PERTES_D_ACCES_S: i64 = 86_400;

impl PertesDAcces {
    /// AUCUNE PERTE — ce que reçoit `component_health_avec`, dont les appelants (des témoins) jugent
    /// autre chose et ne doivent pas hériter de l'ambiant.
    pub(crate) fn aucune() -> Self {
        Self::default()
    }

    /// UNE TABLE DE PERTES, LUE MÊME SI SON VERROU EST EMPOISONNÉ : une table rendue VIDE ferait taire
    /// le voyant alors que le processus a compté des pertes ; on en reprend le contenu.
    pub(crate) fn table(
        m: &std::sync::Mutex<std::collections::BTreeMap<String, (u64, String)>>,
    ) -> std::collections::BTreeMap<String, (u64, String)> {
        m.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// CE QUE LE PROCESSUS A COMPTÉ — le SEUL site qui lit ces compteurs pour la surface d'état.
    pub(crate) fn du_processus() -> Self {
        Self {
            evenements: Self::table(&EVENEMENTS_D_ACCES_NON_ECRITS),
            total_evenements: EVENEMENTS_D_ACCES_NON_ECRITS_TOTAL.load(Ordering::Relaxed),
            derniere_perte_evenement: EVENEMENTS_D_ACCES_DERNIERE_PERTE_TS.load(Ordering::Relaxed),
            traces_operateur: Self::table(&ACCES_OPERATEUR_NON_TRACES),
            total_traces: ACCES_OPERATEUR_NON_TRACES_TOTAL.load(Ordering::Relaxed),
            derniere_perte_trace: ACCES_OPERATEUR_DERNIERE_PERTE_TS.load(Ordering::Relaxed),
        }
    }
}

/// Une ventilation « genre : n (dernière cause : …) » et son total, `None` si rien n'est à avouer
/// (aucune perte, ou dernière perte hors de la fenêtre d'aveu). Le total est le plus grand de la somme
/// ventilée et du total atomique ; l'écart, s'il existe, s'avoue « non ventilé(s) ».
fn ventilation_a_avouer(
    pertes: &std::collections::BTreeMap<String, (u64, String)>,
    total_atomique: u64,
    derniere: i64,
    now_ts: i64,
) -> Option<(u64, String, i64)> {
    let ventile: u64 = pertes.values().map(|(n, _)| *n).sum();
    let total = ventile.max(total_atomique);
    if total == 0 || derniere <= 0 {
        return None;
    }
    let age = (now_ts - derniere).max(0);
    if age >= FENETRE_D_AVEU_DES_PERTES_D_ACCES_S {
        return None;
    }
    let parts: Vec<String> = pertes
        .iter()
        .filter(|(_, (n, _))| *n > 0)
        // `P10.31-j` — le détail du composant `detection` est servi à tout lecteur : la cause y est celle de l'ensemble
        // fermé ou la phrase fixe (`derniere_cause_servie`) ; le texte du moteur est sur la ligne de chaque perte.
        .map(|(g, (n, c))| format!("{g} : {n} (dernière cause : {})", derniere_cause_servie(c)))
        .collect();
    let mut parts = parts;
    if total > ventile {
        parts.push(format!("non ventilé(s) : {}", total - ventile));
    }
    Some((total, parts.join(", "), age))
}

/// `P10.21-n` — LA PORTÉE DU COMPTE, DITE DANS LA PHRASE : les compteurs de pertes sont ceux du
/// PROCESSUS, alors que `component_health` décrit la base du tenant courant. En mode multi-tenant
/// (`PLUME_MULTI_TENANT`, désactivé en prod), une perte dans une autre base que celle-ci jaunit aussi
/// ce voyant ; la phrase ne prétend donc pas que la perte touche CE tenant.
pub(crate) const PORTEE_DES_PERTES_D_ACCES: &str =
    "[compte du processus, toutes bases de tenant confondues, pas seulement celle-ci]";

/// `P10.21-n` — CE QUE LA SURFACE DE DÉTECTION DIT DES PERTES D'ACCÈS. L'état ne peut que DESCENDRE
/// (vert ou inactif -> jaune, jamais rouge par ce seul fait, jamais une remontée), et la phrase
/// S'AJOUTE au détail existant. Aucune perte dans la fenêtre : (état, détail) rendus TELS QUELS.
///
/// POURQUOI LA DÉTECTION ET PAS L'INGEST : la conséquence d'un événement d'accès non écrit est que
/// la détection de force brute et de reconnaissance ne le verra pas ; le voyant d'ingest, lui, parle
/// de la collecte externe (fraîcheur, file, quarantaine), qui reste vraie. Pas ROUGE : les règles
/// tournent, elles sont aveugles à UNE famille d'événements.
pub(crate) fn etat_de_surface_pertes_d_acces(
    etat: &'static str,
    detail: String,
    pertes: &PertesDAcces,
    now_ts: i64,
) -> (&'static str, String) {
    let mut etat = etat;
    let mut detail = detail;
    let portee = PORTEE_DES_PERTES_D_ACCES;
    if let Some((n, ventilation, age)) = ventilation_a_avouer(&pertes.evenements, pertes.total_evenements, pertes.derniere_perte_evenement, now_ts) {
        etat = pire_des_deux(etat, "yellow");
        detail = format!(
            "{detail} ; {n} événement(s) d'accès auto-ingéré(s) NON ÉCRIT(S) depuis le démarrage ({ventilation}) \
             {portee} — la détection ne verra pas ces événements (force brute, reconnaissance) ; dernière perte il y \
             a {age}s, aveu tenu {}h après la dernière perte",
            FENETRE_D_AVEU_DES_PERTES_D_ACCES_S / 3600
        );
    }
    if let Some((n, ventilation, age)) = ventilation_a_avouer(&pertes.traces_operateur, pertes.total_traces, pertes.derniere_perte_trace, now_ts) {
        etat = pire_des_deux(etat, "yellow");
        detail = format!(
            "{detail} ; {n} trace(s) d'accès opérateur cross-tenant NON ÉCRITE(S) depuis le démarrage \
             ({ventilation}) {portee} — la preuve de ces accès manque au journal de contrôle ou au tenant visité ; \
             dernière perte il y a {age}s, aveu tenu {}h après la dernière perte",
            FENETRE_D_AVEU_DES_PERTES_D_ACCES_S / 3600
        );
    }
    (etat, detail)
}

/// LA DURÉE PENDANT LAQUELLE UNE ERREUR DU SUPPORT DE LA BASE TIENT LE COMPOSANT `store` HORS DU VERT : quinze minutes
/// après la DERNIÈRE. Assez longue pour qu'une erreur reproduite par un tick espacé — le pré-chauffage des panneaux
/// (son intervalle est réglable par l'exploitant, jusqu'à plusieurs minutes), la boucle de rollup — tienne
/// le voyant allumé sans clignoter entre deux tours ; assez courte pour qu'une réparation (restauration, base
/// reconstruite) se voie revenir au vert sans redémarrer le démon. Passé ce délai sans nouvelle erreur, l'état
/// revient à ce que le disque dit ; le compte depuis le démarrage, l'instant et le code de la dernière restent servis.
pub(crate) const FENETRE_D_AVEU_DES_ERREURS_DU_SUPPORT_S: i64 = 900;

/// CE QUE LE COMPOSANT `store` DIT DES ERREURS DU SUPPORT DE LA BASE (compte de `sqlite_plafond::ERREURS_DU_SUPPORT`).
/// Une erreur vue depuis moins de `FENETRE_D_AVEU_DES_ERREURS_DU_SUPPORT_S` : l'état ne peut que DESCENDRE (vert ->
/// jaune, un rouge du disque reste rouge) et la phrase S'AJOUTE au détail du disque, en nommant le geste de
/// l'exploitant. Aucune erreur, ou la dernière hors de la fenêtre : (état, détail) rendus TELS QUELS.
///
/// POURQUOI JAUNE ET PAS ROUGE : le vocabulaire des composants réserve le rouge à « en panne » (disque saturé,
/// tick bloqué) ; une erreur du support dit qu'une lecture a été refusée par le moteur, pas que la base ne sert
/// plus — c'est l'état « à regarder ». `posture` suit par la règle commune (`worst_state`), sans cas particulier.
pub(crate) fn etat_de_surface_erreurs_du_support(
    etat: &'static str,
    detail: String,
    erreurs: &crate::sqlite_plafond::ErreursDuSupport,
    now_ts: i64,
) -> (&'static str, String) {
    // Un total nul avec un instant posé est la course entre la pose de l'instant et l'incrément (`noter`) : rien à dire.
    if erreurs.total == 0 {
        return (etat, detail);
    }
    // Un instant jamais posé (zéro) tombe ici hors de la fenêtre : l'âge vaut alors l'horloge entière.
    let age = (now_ts - erreurs.derniere_ts).max(0);
    if age >= FENETRE_D_AVEU_DES_ERREURS_DU_SUPPORT_S {
        return (etat, detail);
    }
    let code = match crate::sqlite_plafond::nom_du_code_etendu(erreurs.dernier_code) {
        Some(nom) => format!("{nom}, code étendu {}", erreurs.dernier_code),
        None => format!("code étendu {}", erreurs.dernier_code),
    };
    (
        pire_des_deux(etat, "yellow"),
        format!(
            "{detail} ; {} erreur(s) du SUPPORT de la base depuis le démarrage {PORTEE_DES_PERTES_D_ACCES} — des \
             lectures ont été refusées par le moteur (entrée-sortie, disque ou fichier corrompu), dernière il y a \
             {age}s ({code}) : vérifier la base par `plume-daemon integrity-check --full` ; aveu tenu {} min après \
             la dernière erreur",
            erreurs.total,
            FENETRE_D_AVEU_DES_ERREURS_DU_SUPPORT_S / 60
        ),
    )
}

/// LES CHAMPS DU COMPOSANT `store` SUR LES ERREURS DU SUPPORT, servis dans et hors de la fenêtre (un fait passé ne
/// s'efface pas) : `support_errors` (compte depuis le démarrage, un vrai zéro quand aucune n'a été vue — le compte
/// est lu sur le processus, il ne peut pas être illisible, d'où l'absence de `_verdict`), et, seulement quand il y
/// en a eu une, `support_errors_last_ts` (instant unix de la dernière) et `support_errors_last_code` (son code étendu).
pub(crate) fn poser_les_erreurs_du_support(
    store: &mut serde_json::Map<String, Value>,
    erreurs: &crate::sqlite_plafond::ErreursDuSupport,
) {
    store.insert("support_errors".into(), json!(erreurs.total));
    if erreurs.total > 0 {
        store.insert("support_errors_last_ts".into(), json!(erreurs.derniere_ts));
        store.insert("support_errors_last_code".into(), json!(erreurs.dernier_code));
    }
}

/// LE CORPS DE `component_health`, avec la fraîcheur des ticks EN ENTRÉE plutôt qu'en ambiant, et
/// AUCUNE perte d'accès (`P10.21-n` : les témoins qui l'appellent jugent autre chose).
pub(crate) fn component_health_avec(
    conn: &Connection,
    spool: &str,
    db_path: &str,
    disk_warn_pct: u8,
    fraicheur: FraicheurDesTicks,
) -> Vec<Value> {
    component_health_avec_pertes(conn, spool, db_path, disk_warn_pct, fraicheur, &PertesDAcces::aucune())
}

/// LE CORPS DE `component_health`, fraîcheur des ticks ET pertes d'accès EN ENTRÉE.
/// `P10.31-j` — le texte du moteur d'une santé du pipeline non lue, dit au journal une fois par cause ET PAR BASE : le
/// composant est lu sur la base du tenant du lecteur, la lecture d'une base saine n'oublie pas la panne d'une autre.
static PIPELINE_NON_LU_AU_JOURNAL: crate::bilan_de_tick::DetailAuJournalParBase = crate::bilan_de_tick::DetailAuJournalParBase::neuf();

pub(crate) fn component_health_avec_pertes(
    conn: &Connection,
    spool: &str,
    db_path: &str,
    disk_warn_pct: u8,
    fraicheur: FraicheurDesTicks,
    pertes_d_acces: &PertesDAcces,
) -> Vec<Value> {
    let now_ts = now();
    let mut out = Vec::new();

    // INGEST : santé du pipeline (fraîcheur globale) + backlog spool. Un silence n'est PAS une panne
    // (doctrine fraîcheur) -> stale = jaune (jamais rouge) ; backlog important = jaune (ingest en retard).
    // `P10.20-g` (2026-09-16) — UNE SEULE LECTURE TYPÉE, LÀ OÙ IL Y EN AVAIT DEUX DONT UNE APLATIE.
    // Ce bloc lisait DEUX FOIS le même `MAX(ts)` sur l'union event∪metric∪snapshot : une fois par
    // `pipeline_is_fresh` (qui rendait « pas frais » sur une lecture ratée) et une fois ici par
    // `.ok().flatten()` (qui rendait « aucune donnée »). Les deux replis se composaient dans le PIRE
    // sens : une base illisible sortait en `idle` — « aucune donnée encore ingérée » —, c'est-à-dire
    // l'état d'une installation NEUVE, servi sur `/api/system/health`, sur le paquet de diagnostic et
    // sur `/metrics`. Un exploitant qui voit « idle » cherche pourquoi ses collecteurs n'émettent pas ;
    // il ne cherche pas pourquoi sa base ne se lit plus. La lecture est désormais UNE, et son échec est
    // un troisième cas NOMMÉ, jamais un verdict.
    let dernier_point = crate::handlers::freshness::dernier_point_de_donnee(conn);
    if dernier_point.is_ok() {
        PIPELINE_NON_LU_AU_JOURNAL.oublier(db_path);
    }
    let fresh = matches!(&dernier_point, Ok(Some(m)) if now_ts - m < 600);
    let queue = spool_queue_depth(spool);
    let had_data: Option<i64> = dernier_point.as_ref().ok().copied().flatten();
    // S32 — LE CAS ILLISIBLE EST TRAITÉ EN PREMIER, ET IL NE PEUT PAS ÊTRE VERT. Une file dont le
    // répertoire a disparu se lisait ici comme une file VIDE : le composant retombait sur la fraîcheur
    // et pouvait annoncer « données fraîches » alors que la voie spool était peut-être morte sans que
    // rien ne puisse le dire. Ce n'est pas ROUGE (la voie HTTP d'ingest, elle, continue peut-être de
    // servir) : c'est JAUNE, l'état qui appelle un regard. La cause est nommée dans le détail.
    let (istate, idetail) = match queue.valeur() {
        None => (
            "yellow",
            format!(
                "profondeur de la file d'ingest NON LISIBLE ({}) : ce n'est PAS « file vide », c'est \
                 « pas de mesure » — un retard d'ingest ne serait pas visible ici.",
                queue.detail().unwrap_or("cause non renseignée")
            ),
        ),
        Some(&n) if n > 500 => ("yellow", format!("backlog spool : {n} fichiers en attente")),
        // `P10.20-g` — LA LECTURE NON FAITE PASSE AVANT « aucune donnée », parce que c'est exactement
        // pour elle qu'on la prenait. JAUNE, comme la file non lisible juste au-dessus : la voie d'ingest
        // n'est pas constatée en panne (elle n'a pas été regardée), et l'état qui appelle un regard est
        // le seul honnête.
        // `P10.31-j` — le détail du composant est servi à tout lecteur : le texte du moteur part au journal, une fois tant
        // que la même cause dure sur la même base (le composant est relu à chaque lecture), jamais dans la phrase. La ligne
        // nomme la base (son chemin, qui porte le répertoire du tenant en mode multi-tenant) : aucun tour n'est posé dans
        // un gestionnaire, et l'exploitant doit savoir laquelle ne se lit pas.
        Some(_) if dernier_point.is_err() => {
            if let Err(e) = &dernier_point {
                PIPELINE_NON_LU_AU_JOURNAL.dire(db_path, &format!("santé du pipeline d'ingest de la base {db_path} : {e}"));
            }
            (
                "yellow",
                format!(
                    "santé du pipeline d'ingest NON LUE ({}) : ce n'est PAS « aucune donnée ingérée » et ce \
                     n'est pas « collecte arrêtée » — la dernière donnée reçue n'a pas pu être lue, donc ni \
                     la fraîcheur ni l'existence de données ne sont établies ici.",
                    crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL
                ),
            )
        }
        Some(_) if had_data.is_none() => ("idle", "aucune donnée encore ingérée".to_string()),
        Some(_) if fresh => ("green", "données fraîches (< 10 min)".to_string()),
        Some(_) => ("yellow", "aucune donnée récente (source calme ou collecte arrêtée)".to_string()),
    };
    // P4.1-r — CE QUE LE DERNIER PASSAGE SUR LE SPOOL A ABANDONNÉ, ou l'aveu qu'il n'a pas pu l'énumérer.
    // Distinct de la profondeur de file : celle-ci dit combien attendent, ceci dit combien ont été
    // laissés de côté (quarantaine, illisibles) — un fichier abandonné à chaque passage reste dans la
    // file et ne s'ingère jamais, et seul ce compte le fait voir.
    // P10.7-x — LE COMPOSANT NOMME SON NOM, ET C'EST CE MÊME NOM QUI DIT QUELLES PASSES IL PORTE : une
    // seule constante écrit les deux, donc l'entrée de `COMPOSANTS` et l'objet servi ne peuvent pas se
    // désigner différemment.
    // `P4.1-v` — LA QUARANTAINE NE MASQUE AUCUN ÉTAT, ELLE DÉCLASSE ET S'AJOUTE. Elle est un fait
    // DIFFÉRENT de la fraîcheur et du retard : les lots ne sont ni perdus ni en attente, ils sont
    // SORTIS de la file. Annoncer « données fraîches » pendant que 760 lots dorment à côté est
    // exactement le mensonge que cette clé ferme — mais écraser le détail existant en effacerait un
    // autre. Le verdict ne peut donc que DESCENDRE (vert ou inactif -> jaune, jamais l'inverse), et
    // la phrase s'AJOUTE. Elle nomme le geste : un compte sans geste de fermeture serait une rançon.
    let quarantaine = spool_quarantine_depth(spool);
    let (istate, idetail) = match quarantaine.valeur() {
        Some(&q) if q > 0 => (
            if istate == "red" { istate } else { "yellow" },
            format!(
                "{idetail} — ET {q} lot(s) d'ingest en QUARANTAINE : écartés de la file, conservés et \
                 rejouables, mais JAMAIS entrés en base tant que personne ne les y remet. Geste : \
                 `plume-daemon spool-requeue`.",
            ),
        ),
        None => (
            if istate == "red" { istate } else { "yellow" },
            format!(
                "{idetail} — et la QUARANTAINE n'est PAS LISIBLE ({}) : ce n'est pas « aucun lot \
                 écarté », c'est « pas de mesure ».",
                quarantaine.detail().unwrap_or("cause non renseignée")
            ),
        ),
        Some(_) => (istate, idetail),
    };
    let bilan_ingest = crate::bilan_de_tick::bilan_du_composant(crate::bilan_de_tick::COMPOSANT_INGEST);
    let (istate, idetail) = crate::bilan_de_tick::etat_de_surface(istate, idetail, bilan_ingest.as_ref());
    let mut ingest = serde_json::Map::new();
    ingest.insert("component".into(), json!(crate::bilan_de_tick::COMPOSANT_INGEST));
    ingest.insert("state".into(), json!(istate));
    ingest.insert("detail".into(), json!(idetail));
    queue.poser_dans(&mut ingest, "queue_depth");
    quarantaine.poser_dans(&mut ingest, "quarantine_depth");
    crate::bilan_de_tick::poser_bilan(&mut ingest, "abandons_dernier_passage", bilan_ingest.as_ref());
    out.push(Value::Object(ingest));

    // DÉTECTION : le scheduler de règles tick-t-il ? (SCHED_RULE_LAST_TS). 0 = pas encore tické (boot) -> idle.
    // P4.1-r — ET QU'A-T-IL ÉVALUÉ ? Un tick à l'heure qui n'a pas pu lire ses règles était VERT ici :
    // le bilan publié par le planificateur (règles + incidents de risque) le rend ROUGE, et des règles
    // abandonnées (compilation refusée, évaluation en échec) le rendent JAUNE, avec leur compte.
    let rule_last = fraicheur.regles;
    let (dstate, ddetail) = tick_health(rule_last, now_ts, 120, 600, "scheduler de règles");
    let bilan_detection = crate::bilan_de_tick::bilan_du_composant(crate::bilan_de_tick::COMPOSANT_DETECTION);
    let (dstate, ddetail) = crate::bilan_de_tick::etat_de_surface(dstate, ddetail, bilan_detection.as_ref());
    // P10.7-n — ET AVEC QUOI DÉTECTE-T-ON ? Le magasin d'indicateurs savait déjà dire, sur SA route
    // (`/api/threat-intel/coverage`), que son cache tourne sur un jeu PÉRIMÉ — la table `ioc` n'a pas
    // pu être relue, le jeu précédent est CONSERVÉ, la correspondance à l'ingest continue dessus. Ni
    // ce voyant ni `/metrics` ne le portaient : un exploitant qui ne regarde que le vert-orange-rouge
    // voyait « détection : verte » pendant que le jeu vieillissait sans borne. La mesure n'est PAS un
    // bilan de tick (elle vit dans un registre à part, keyé par `db_path`, donc par TENANT) : elle
    // entre par `etat_de_surface_jeu_conserve`, qui est JAUNE là où un tick aveugle est rouge.
    let cache_indicateurs = ioc_reload_dernier(db_path);
    let (dstate, ddetail) = crate::bilan_de_tick::etat_de_surface_jeu_conserve(
        dstate, ddetail, "le cache d'indicateurs (threat-intel)", cache_indicateurs.as_ref(),
    );
    // `P10.21-n` — ET LA DÉTECTION VOIT-ELLE LES ÉVÉNEMENTS D'ACCÈS ? Une perte dans la fenêtre d'aveu
    // jaunit le voyant (jamais rouge, jamais une remontée) et la phrase nomme genre, compte et cause.
    let (dstate, ddetail) = etat_de_surface_pertes_d_acces(dstate, ddetail, pertes_d_acces, now_ts);
    // `P10.20-b` — LE NOMBRE DE RÈGLES ACTIVES N'EST ÉCRIT QUE S'IL A ÉTÉ LU. `unwrap_or(0)` servait
    // `enabled_rules: 0` — « aucune règle active » — sur une lecture ratée de `rule`. Lu : la clé est
    // posée à l'identique, et rien d'autre. Non lu : la clé est ABSENTE, `enabled_rules_verdict` /
    // `_cause` / `_detail` disent pourquoi (convention `S32`) — la console les lit à côté de la pastille
    // du composant (`COMPOSANT_LBL`, web/system.js) — et le composant passe au JAUNE, jamais au rouge :
    // le planificateur peut très bien tourner, mais on ne sait plus avec combien de règles.
    static REGLES_ACTIVES_AU_JOURNAL: crate::bilan_de_tick::DetailAuJournalParBase =
        crate::bilan_de_tick::DetailAuJournalParBase::neuf();
    let n_rules = compte_lu_ou_avoue(
        conn.query_row("SELECT COUNT(*) FROM rule WHERE enabled=1", [], |r| r.get(0)),
        "nombre de règles actives",
        "« zéro règle active »",
        db_path,
        &REGLES_ACTIVES_AU_JOURNAL,
    );
    let (dstate, ddetail) = match n_rules.detail() {
        Some(d) => (
            pire_des_deux(dstate, "yellow"),
            format!("{ddetail} — et le {d}."),
        ),
        _ => (dstate, ddetail),
    };
    let mut detection = serde_json::Map::new();
    detection.insert("component".into(), json!(crate::bilan_de_tick::COMPOSANT_DETECTION));
    detection.insert("state".into(), json!(dstate));
    detection.insert("detail".into(), json!(ddetail));
    match &n_rules {
        mesure_environnement::Mesure::Lue(n) => {
            detection.insert("enabled_rules".into(), json!(n));
        }
        non_lu => non_lu.poser_dans(&mut detection, "enabled_rules"),
    }
    detection.insert("last_tick".into(), json!(rule_last));
    crate::bilan_de_tick::poser_bilan(&mut detection, "abandons_dernier_tick", bilan_detection.as_ref());
    // Convention `S32` : la valeur n'apparaît QUE si elle a été lue. Aucun rechargement encore
    // (démarrage) -> AUCUNE clé posée : l'absence se lit « pas encore », jamais « zéro indicateur ».
    if let Some(m) = &cache_indicateurs {
        m.poser_dans(&mut detection, "cache_indicateurs");
    }
    out.push(Value::Object(detection));

    // ROLLUPS : la boucle de rollup tick-t-elle ? (intervalle défaut 120 s).
    let rollup_last = fraicheur.rollups;
    let (rstate, rdetail) = tick_health(rollup_last, now_ts, 300, 900, "boucle de rollup");
    out.push(json!({ "component": "rollups", "state": rstate, "detail": rdetail, "last_tick": rollup_last }));

    // STORE : disque de données (statvfs). >95% rouge, > seuil jaune, sinon vert. DB ouvrable (on lit ici) = ok.
    let dir = std::path::Path::new(db_path)
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_string());
    // S32 — MÊME FIGURE QUE LA FILE D'INGEST, et elle était PIRE ICI : une mesure `statvfs` en échec
    // rendait l'état VERT *et* publiait `disk_used_pct: 0`, c'est-à-dire « disque vide, tout va bien »
    // au moment précis où plus rien n'était mesuré. Le pourcentage est désormais ABSENT quand il n'a
    // pas été mesuré, et l'état est JAUNE : ne pas savoir si le volume de données sature n'est pas un
    // état sain. Ce n'est pas rouge — la base répond, on vient d'y lire.
    // `P10.31-j` — le détail est servi à tout lecteur (`store.detail`, `store.disk_used_pct_detail`) : le répertoire de la
    // base (celui du tenant en mode multi-tenant) part au journal, une fois par cause et par base, jamais dans la phrase.
    static DISQUE_AU_JOURNAL: crate::bilan_de_tick::DetailAuJournalParBase = crate::bilan_de_tick::DetailAuJournalParBase::neuf();
    let mesure_disque = detail_au_journal_par_base(
        match fs_total_avail_mb(&dir).and_then(|(t, a)| disk_used_pct(t, a).map(|p| (p, t, a))) {
            Some(x) => mesure_environnement::Mesure::Lue(x),
            None => mesure_environnement::Mesure::Illisible {
                cause: mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
                detail: format!("statvfs({dir}) : usage disque indisponible"),
            },
        },
        &DISQUE_AU_JOURNAL,
        db_path,
        "usage disque",
        "statvfs du répertoire de la base en échec",
        crate::bilan_de_tick::TEXTE_DU_SYSTEME_AU_JOURNAL,
    );
    let (sstate, sdetail) = match mesure_disque.valeur() {
        Some(&(pct, total, avail)) => {
            let warn = if disk_warn_pct == 0 { 85 } else { disk_warn_pct };
            let st = if pct > 95 { "red" } else if pct > warn { "yellow" } else { "green" };
            (st, format!("disque données {pct}% utilisé ({avail} Mo libres / {total} Mo)"))
        }
        None => (
            "yellow",
            format!(
                "usage disque NON LISIBLE ({}) : impossible de dire si le volume de données sature.",
                mesure_disque.detail().unwrap_or("cause non renseignée")
            ),
        ),
    };
    // ET LA BASE SE LIT-ELLE ? Un disque à moitié vide ne dit rien d'une base qui rend des erreurs du support
    // (corruption, entrée-sortie) : le compte du processus, tenu au site unique de la ligne `[sqlite]`, jaunit le
    // composant tant que la dernière est récente.
    let erreurs_du_support = crate::sqlite_plafond::ErreursDuSupport::du_processus();
    let (sstate, sdetail) = etat_de_surface_erreurs_du_support(sstate, sdetail, &erreurs_du_support, now_ts);
    // ET SA STRUCTURE PLEIN-TEXTE SE LIT-ELLE ENCORE ? Le moteur refuse de décoder une structure FTS5 de plus de
    // `LIMITE_DU_MOTEUR` niveaux, et toute insertion échoue alors : le composant le voit à l'approche, une ligne
    // lue par index (`compactage_fts::niveaux_des_index_de_la_base`).
    let niveaux_fts = crate::compactage_fts::niveaux_des_index_de_la_base(conn, db_path);
    let (sstate, sdetail) = crate::compactage_fts::etat_de_surface_niveaux(sstate, sdetail, &niveaux_fts);
    let mut store = serde_json::Map::new();
    store.insert("component".into(), json!("store"));
    store.insert("state".into(), json!(sstate));
    store.insert("detail".into(), json!(sdetail));
    poser_les_erreurs_du_support(&mut store, &erreurs_du_support);
    // Le pourcentage SEUL (pas le triplet) part dans le JSON : c'est lui que le panneau lit. Le
    // verdict et la cause voyagent avec, donc « 0 % » et « pas mesuré » ne se ressemblent plus.
    let pourcentage = match mesure_disque {
        mesure_environnement::Mesure::Lue((pct, _, _)) => mesure_environnement::Mesure::Lue(pct as u64),
        mesure_environnement::Mesure::Illisible { cause, detail } => {
            mesure_environnement::Mesure::Illisible { cause, detail }
        }
    };
    pourcentage.poser_dans(&mut store, "disk_used_pct");
    db_size_bytes(db_path).poser_dans(&mut store, "db_size_bytes");
    crate::compactage_fts::plus_grand_nombre_de_niveaux(&niveaux_fts).poser_dans(&mut store, "fts_levels");
    crate::compactage_fts::poser_les_niveaux_par_index(&mut store, &niveaux_fts);
    out.push(Value::Object(store));

    // FORWARDER (#50 outputs/destinations) : table vide -> idle (mode 0). Une destination ACTIVE en erreur
    // (last_error non vide) -> jaune. Sinon vert. Table absente au catalogue (schéma < v92) -> idle ;
    // catalogue ou table NON LUS -> jaune (`P10.20-b`).
    let (fstate, fdetail) = destination_health_de_la_base(conn, db_path);
    // P4.1-r — une liste de destinations qu'on n'a pas pu lire n'était ni « en erreur » ni « OK » : rien.
    let bilan_forwarder = crate::bilan_de_tick::bilan_du_composant(crate::bilan_de_tick::COMPOSANT_FORWARDER);
    let (fstate, fdetail) = crate::bilan_de_tick::etat_de_surface(fstate, fdetail, bilan_forwarder.as_ref());
    let mut forwarder = serde_json::Map::new();
    forwarder.insert("component".into(), json!(crate::bilan_de_tick::COMPOSANT_FORWARDER));
    forwarder.insert("state".into(), json!(fstate));
    forwarder.insert("detail".into(), json!(fdetail));
    crate::bilan_de_tick::poser_bilan(&mut forwarder, "abandons_dernier_tick", bilan_forwarder.as_ref());
    out.push(Value::Object(forwarder));

    // PASSES DE FOND (P10.7-x) — LE COMPLÉMENT : tout ce qu'AUCUN composant ci-dessus ne revendique.
    // Sans lui, une passe de fond qui publie un aveu — la boucle qui ANCRE la chaîne d'intégrité, la
    // passe `config.d` du démarrage — le publiait dans le vide : aucun voyant ne bougeait, et la
    // posture globale restait celle d'un système « qui va bien ». Le composant existe TOUJOURS, même
    // quand rien n'est orphelin : son absence se lirait, elle aussi, « rien à signaler ».
    let orphelins = crate::bilan_de_tick::bilans_orphelins();
    let (bstate, bdetail) = crate::bilan_de_tick::etat_des_passes_orphelines(&orphelins);
    let mut passes = serde_json::Map::new();
    passes.insert("component".into(), json!(crate::bilan_de_tick::COMPOSANT_PASSES_DE_FOND));
    passes.insert("state".into(), json!(bstate));
    passes.insert("detail".into(), json!(bdetail));
    // Les noms BRUTS ici (le JSON n'a pas l'alphabet contraint de Prometheus) : c'est ce qui distingue
    // deux passes que la réduction du nom de série rapprocherait.
    for (nom, m) in &orphelins {
        m.poser_dans(&mut passes, &format!("{nom}_abandons"));
    }
    out.push(Value::Object(passes));

    // RESTAURATION (P8.3-a) : depuis quand une archive n'a-t-elle pas été REMISE EN SERVICE ? Lecture
    // d'UNE ligne `meta`, jamais un scan. Le composant est le seul du lot dont l'état ne décrit pas un
    // sous-système en marche mais une PREUVE MANQUANTE — et c'est précisément ce qui, sans lui, ne se
    // lisait nulle part : une sauvegarde dont aucune ligne n'a jamais été restaurée reste une garantie
    // non éprouvée, et rien ne le disait. Le mode d'escrow est dérivé du réglage qui PRODUIT les
    // archives (`PLUME_BACKUP_AGE_RECIPIENT`), pour qu'un exercice mené sur le chemin symétrique ne
    // puisse pas passer pour un exercice du chemin d'escrow.
    out.push(crate::exercice_de_restauration::composant(conn, crate::backup_age_recipient().is_some(), now_ts));

    // COPIE HORS SITE : depuis quand le poste qui TIRE les sauvegardes hors de ce disque n'a-t-il rien
    // attesté ? Lecture d'un fichier d'une ligne, borné, jamais la base. Réglage absent -> « non
    // déclarée » (jaune) ; fichier absent, illisible ou mal formé -> refus nommé, jamais « jamais copiée ».
    out.push(crate::copie_hors_site::composant(now_ts));

    out
}

/// Santé d'un tick de fond depuis son dernier horodatage : 0 = jamais tické (boot) -> idle ; frais < warn ->
/// green ; < crit -> yellow ; au-delà -> red (le worker est probablement bloqué).
fn tick_health(last_ts: i64, now_ts: i64, warn_s: i64, crit_s: i64, what: &str) -> (&'static str, String) {
    if last_ts == 0 {
        return ("idle", format!("{what} : pas encore exécuté (démarrage)"));
    }
    let age = now_ts - last_ts;
    if age < warn_s {
        ("green", format!("{what} actif (dernier tick il y a {age}s)"))
    } else if age < crit_s {
        ("yellow", format!("{what} en retard (dernier tick il y a {age}s)"))
    } else {
        ("red", format!("{what} bloqué ? (dernier tick il y a {age}s)"))
    }
}

/// Santé du forwarder depuis la table `destination` (#50). Table absente (constatée au catalogue) ou
/// vide -> idle ; une destination active en erreur -> jaune ; sinon vert.
///
/// `P10.20-b` — TROIS ISSUES PAR LECTURE, ET LA TROISIÈME N'EST JAMAIS UN VERDICT. Une lecture ratée
/// du compte rendait « idle, aucune destination configurée » (l'état calme d'une installation sans
/// sortie) et une lecture ratée du nombre en erreur rendait « green, N destination(s) OK » alors que
/// le composant pouvait porter des erreurs. L'absence de la table n'est plus DÉDUITE d'une erreur :
/// elle est LUE au catalogue. Une lecture non faite est JAUNE, comme le pipeline d'ingest non lu, et
/// la phrase dit ce qu'elle n'est pas. `P10.31-j` : le texte du moteur n'entre plus dans le détail, il part au journal
/// (`destination_health_de_la_base`). TÉMOINS SEULEMENT : la production lit sur la base nommée
/// (`component_health_avec_pertes`) ; cette enveloppe prend la base de la connexion.
#[cfg(test)]
pub(crate) fn destination_health(conn: &Connection) -> (&'static str, String) {
    destination_health_de_la_base(conn, conn.path().unwrap_or_default())
}

/// `P10.31-j` — LE CORPS DE `destination_health`, la base nommée. Le détail du composant `forwarder` est servi à tout
/// lecteur (santé, métriques, paquet de diagnostic) : une lecture non faite y dit ce qui n'a pas été lu et que le texte
/// du moteur est au journal, où il part une fois par cause et par base (le composant est relu à chaque lecture, sur la
/// base du tenant du lecteur) ; une lecture complète oublie la panne de CETTE base.
pub(crate) fn destination_health_de_la_base(conn: &Connection, base: &str) -> (&'static str, String) {
    static AU_JOURNAL: crate::bilan_de_tick::DetailAuJournalParBase = crate::bilan_de_tick::DetailAuJournalParBase::neuf();
    let non_lue = |quoi: &str, e: &rusqlite::Error| -> (&'static str, String) {
        AU_JOURNAL.dire(base, &format!("état des destinations de la base {base} : {quoi} : {e}"));
        (
            "yellow",
            format!(
                "état des destinations NON LU ({quoi} : {}) : ce n'est PAS « aucune destination \
                 configurée » et ce n'est PAS « destination(s) OK » — ni le nombre de destinations ni \
                 leurs erreurs ne sont établis ici.",
                crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL
            ),
        )
    };
    let presente: Result<bool, rusqlite::Error> = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='destination')",
        [],
        |r| r.get(0),
    );
    match presente {
        Err(e) => return non_lue("présence de la table au catalogue", &e),
        Ok(false) => {
            AU_JOURNAL.oublier(base);
            return ("idle", "aucune destination configurée".to_string());
        }
        Ok(true) => {}
    }
    let total: i64 = match conn.query_row("SELECT COUNT(*) FROM destination", [], |r| r.get(0)) {
        Ok(n) => n,
        Err(e) => return non_lue("nombre de destinations", &e),
    };
    if total == 0 {
        AU_JOURNAL.oublier(base);
        return ("idle", "aucune destination configurée".to_string());
    }
    let errored: i64 = match conn.query_row(
        "SELECT COUNT(*) FROM destination WHERE enabled=1 AND COALESCE(last_error,'')<>''",
        [],
        |r| r.get(0),
    ) {
        Ok(n) => n,
        Err(e) => {
            AU_JOURNAL.dire(base, &format!("état des destinations de la base {base} : nombre de destinations en erreur : {e}"));
            return (
                "yellow",
                format!(
                    "{total} destination(s) configurée(s), mais le nombre de destinations EN ERREUR est \
                     NON LU ({}) : ce n'est PAS « destination(s) OK ».",
                    crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL
                ),
            );
        }
    };
    AU_JOURNAL.oublier(base);
    if errored > 0 {
        ("yellow", format!("{errored}/{total} destination(s) en erreur"))
    } else {
        ("green", format!("{total} destination(s) OK"))
    }
}

/// Le PIRE de deux états (red > yellow > green > idle) — un seul auteur pour cet ordre, partagé avec
/// `worst_state` et avec le bilan de tick (`bilan_de_tick::etat_de_surface`).
pub(crate) fn pire_des_deux(a: &'static str, b: &'static str) -> &'static str {
    fn rang(e: &str) -> u8 {
        match e {
            "red" => 3,
            "yellow" => 2,
            "green" => 1,
            _ => 0,
        }
    }
    if rang(b) > rang(a) { b } else { a }
}

/// L'état PIRE d'un ensemble de composants -> posture globale (red > yellow > green/idle).
pub(crate) fn worst_state(components: &[Value]) -> &'static str {
    let mut worst = "green";
    for c in components {
        match c.get("state").and_then(|s| s.as_str()) {
            Some("red") => return "red",
            Some("yellow") => worst = "yellow",
            _ => {}
        }
    }
    worst
}

// ---------- exposition ----------
/// Échantillon de self-métriques (valeurs numériques uniquement — jamais un secret/PII), factorisé pour
/// /metrics (texte Prometheus) ET /api/system/metrics (JSON du panneau UI). Lecture SEULE, tables petites.
/// `P10.20-b` — LA VERSION DE SCHÉMA ENTRE ICI TELLE QU'ELLE A ÉTÉ OBTENUE, pas comme un entier. Un
/// `i64` en paramètre ne laissait aucune place à « non établie » : l'appelant retombait sur `1` avant
/// d'appeler, et l'exposition affirmait une version que personne n'avait lue.
pub(crate) fn gather_json(conn: &Connection, spool: &str, db_path: &str, schema_version: &crate::handlers::system::VersionDeSchema, disk_warn_pct: u8) -> Value {
    let now_ts = now();
    // S32 — LE COUPLE PROCESSEUR/MÉMOIRE N'EST PLUS DÉPLIÉ SUR UN ZÉRO. `unwrap_or((0.0, 0))` publiait
    // « processus au repos, aucune mémoire résidente » quand `/proc` était illisible : les deux valeurs
    // les plus calmes de la série, indiscernables d'un vrai repos. Les deux nombres sont maintenant
    // ABSENTS du JSON quand ils n'ont pas été lus (donc absents de `/metrics`, cf. `g()` plus bas), et
    // l'objet `process` porte le verdict et la cause.
    let processeur_memoire = proc_self_cpu_rss();
    let mut process = serde_json::Map::new();
    if let Some(&(cpu, rss)) = processeur_memoire.valeur() {
        process.insert("cpu_seconds".into(), json!(cpu));
        process.insert("rss_bytes".into(), json!(rss));
    }
    process.insert("verdict".into(), json!(processeur_memoire.verdict()));
    process.insert("cause".into(), json!(processeur_memoire.cause()));
    if let Some(d) = processeur_memoire.detail() {
        process.insert("detail".into(), json!(d));
    }
    let (p50, p95, lat_n) = search_quantiles();
    // ingest « dernière heure » depuis event_rollup (pré-agrégé, ~ms) -> débit sans scanner `event`.
    // `P10.20-b` — LES DEUX COMPTES DE LA BASE NE SONT ÉCRITS QUE S'ILS ONT ÉTÉ LUS. `unwrap_or(0)`
    // servait « Ingest / h 0 » et « Alertes ouvertes 0 » — les deux valeurs les plus calmes de l'écran —
    // quand `event_rollup` ou `alert` ne répondait pas. Lu : la clé est posée à l'identique, et rien
    // d'autre (le corps nominal ne change pas d'un octet). Non lu : la clé est ABSENTE et
    // `<clé>_verdict` / `_cause` / `_detail` disent pourquoi (convention `S32`) ; `/metrics` saute la
    // série de valeur et expose la jauge de lisibilité, comme ses voisines.
    static DEBIT_AU_JOURNAL: crate::bilan_de_tick::DetailAuJournalParBase = crate::bilan_de_tick::DetailAuJournalParBase::neuf();
    static ALERTES_OUVERTES_AU_JOURNAL: crate::bilan_de_tick::DetailAuJournalParBase =
        crate::bilan_de_tick::DetailAuJournalParBase::neuf();
    let events_1h = compte_lu_ou_avoue(
        conn.query_row("SELECT COALESCE(SUM(n),0) FROM event_rollup WHERE bucket>=?1", params![now_ts - 3600], |r| r.get(0)),
        "débit d'ingest de la dernière heure (event_rollup)",
        "« aucun événement ingéré »",
        db_path,
        &DEBIT_AU_JOURNAL,
    );
    let alerts_open = compte_lu_ou_avoue(
        conn.query_row("SELECT COUNT(*) FROM alert WHERE status='new'", [], |r| r.get(0)),
        "nombre d'alertes ouvertes (alert)",
        "« aucune alerte ouverte »",
        db_path,
        &ALERTES_OUVERTES_AU_JOURNAL,
    );
    let components = component_health(conn, spool, db_path, disk_warn_pct);
    let posture = worst_state(&components);
    // ACK-DROP Pub/Sub : la surface est DÉRIVÉE de `AckDrop::TOUTES`, jamais réécrite ici. Une raison ajoutée
    // demain apparaît dans `/metrics` sans qu'on y pense — l'oubli d'exposition n'est pas une option offerte.
    let pubsub_ackdrop_par_raison: serde_json::Map<String, Value> = crate::ingest::pubsub::AckDrop::TOUTES
        .iter()
        .map(|r| (r.libelle().to_string(), json!(PUBSUB_ACKDROP[r.rang()].load(Ordering::Relaxed))))
        .collect();
    let pubsub_ackdrop_total: u64 = PUBSUB_ACKDROP.iter().map(|c| c.load(Ordering::Relaxed)).sum();
    // S32 — les deux objets qui portent une mesure d'environnement sont construits en `Map` plutôt
    // qu'écrits littéralement : c'est `poser_dans` qui décide d'écrire ou non le nombre, et lui seul.
    // Un littéral `"queue_depth": …` obligerait à produire une valeur dans tous les cas — c'est-à-dire
    // à réinventer le zéro que ce lot retire.
    let mut ingest = serde_json::Map::new();
    ingest.insert("events_total".into(), json!(INGEST_EVENTS_TOTAL.load(Ordering::Relaxed)));
    ingest.insert("files_total".into(), json!(INGEST_FILES_TOTAL.load(Ordering::Relaxed)));
    match &events_1h {
        mesure_environnement::Mesure::Lue(n) => {
            ingest.insert("events_1h".into(), json!(n));
        }
        non_lu => non_lu.poser_dans(&mut ingest, "events_1h"),
    }
    spool_queue_depth(spool).poser_dans(&mut ingest, "queue_depth");
    spool_quarantine_depth(spool).poser_dans(&mut ingest, "quarantine_depth");
    ingest.insert("push_zero_map_total".into(), json!(PUSH_ZERO_MAP_TOTAL.load(Ordering::Relaxed)));
    // `P4.12-f` — le compte des renommages clients tus par une clé de producteur, et par quelle clé.
    ingest.insert("field_preempted_total".into(), json!(INGEST_CHAMP_PREEMPTE_TOTAL.load(Ordering::Relaxed)));
    ingest.insert("fields_preempted".into(), json!(CHAMPS_PREEMPTES.lock().map(|m| m.clone()).unwrap_or_default()));
    // `P4.12-b` — les événements indexés sans adresse source, et par quelle source.
    ingest.insert("events_without_src_ip_total".into(), json!(INGEST_SANS_ADRESSE_SOURCE_TOTAL.load(Ordering::Relaxed)));
    ingest.insert("sources_without_src_ip".into(), json!(SOURCES_SANS_ADRESSE.lock().map(|m| m.clone()).unwrap_or_default()));
    // `P3.10-a` — les lignes d'en-tête CSV reconnues par un parseur déclaratif, laissées sans capture.
    ingest.insert("csv_header_lines_total".into(), json!(INGEST_EN_TETES_CSV_TOTAL.load(Ordering::Relaxed)));
    ingest.insert("spool_barriere_fichier_total".into(), json!(SPOOL_BARRIERE_FICHIER_TOTAL.load(Ordering::Relaxed)));
    ingest.insert("spool_barriere_repertoire_total".into(), json!(SPOOL_BARRIERE_REPERTOIRE_TOTAL.load(Ordering::Relaxed)));
    ingest.insert("spool_barriere_echec_total".into(), json!(SPOOL_BARRIERE_ECHEC_TOTAL.load(Ordering::Relaxed)));
    // `P10.20-z` — les événements d'accès auto-ingérés que la base n'a pas pris, et par quel genre.
    ingest.insert("evenements_d_acces_non_ecrits_total".into(), json!(EVENEMENTS_D_ACCES_NON_ECRITS_TOTAL.load(Ordering::Relaxed)));
    // `P10.31-j` — chaque dernière cause par `derniere_cause_servie` : jamais le texte du moteur.
    ingest.insert("evenements_d_acces_non_ecrits".into(), Value::Object(ventilation_servie(&EVENEMENTS_D_ACCES_NON_ECRITS)));
    // `P10.21-g` — les accès opérateur cross-tenant dont une trace n'a pas été écrite, et laquelle.
    ingest.insert("acces_operateur_non_traces_total".into(), json!(ACCES_OPERATEUR_NON_TRACES_TOTAL.load(Ordering::Relaxed)));
    ingest.insert("acces_operateur_non_traces".into(), Value::Object(ventilation_servie(&ACCES_OPERATEUR_NON_TRACES)));
    ingest.insert("pubsub_ackdrop_total".into(), json!(pubsub_ackdrop_total));
    ingest.insert("pubsub_ackdrop_par_raison".into(), Value::Object(pubsub_ackdrop_par_raison));
    // S33 — L'IDENTITÉ DE L'HÔTE PORTE SON VERDICT, PAS SA VALEUR. Elle décide quelles actions de
    // réponse s'exécutent localement ; quand elle n'est pas lisible, les actions CIBLÉES ne sont plus
    // réclamées ici, et c'est un fait qu'un exploitant doit pouvoir voir. Le NOM, lui, ne part pas :
    // ce n'est pas un nombre, et le mettre en étiquette ferait de chaque machine une série de plus.
    let mut hote = serde_json::Map::new();
    // `P10.31-j` — servie sans le chemin lu ni le texte du système (`identite_hote_servie`).
    identite_hote_servie().poser_verdict_dans(&mut hote, "identity");
    let mut db = serde_json::Map::new();
    db_size_bytes(db_path).poser_dans(&mut db, "size_bytes");
    // `ventilation` = la DERNIÈRE tentative du tick lent, servie DEPUIS LE CACHE : lire /metrics ou le
    // panneau Système ne déclenche JAMAIS un parcours dbstat. `null` = jamais mesuré ;
    // `{"mesuree":false,…}` = mesure REFUSÉE (jamais un objet de zéros).
    db.insert("ventilation".into(), ventilation_servie_sans_detail(ventilation_serie::json(&ventilation_serie::derniere(), now_ts)));
    // P4.1-r — LE BILAN DU DERNIER TICK DE CHAQUE BOUCLE DE FOND, à côté de ses compteurs de ticks : un
    // tick compté n'est pas un tick qui a évalué. Convention `S32` (`<boucle>_abandons[_verdict|_cause|
    // _detail]`) ; ABSENT avant le premier tick, jamais un zéro inventé.
    let mut scheduler = serde_json::Map::new();
    scheduler.insert("rule_ticks_total".into(), json!(SCHED_RULE_TICKS.load(Ordering::Relaxed)));
    scheduler.insert("rule_last_tick".into(), json!(SCHED_RULE_LAST_TS.load(Ordering::Relaxed)));
    scheduler.insert("rollup_ticks_total".into(), json!(SCHED_ROLLUP_TICKS.load(Ordering::Relaxed)));
    scheduler.insert("rollup_last_tick".into(), json!(SCHED_ROLLUP_LAST_TS.load(Ordering::Relaxed)));
    // `P10.7-f` (lot 106) — les balayages de fond qui n'ont pas pu lire leur liste de travail, par balayage.
    scheduler.insert("ticks_aveugles_total".into(), json!(TICKS_AVEUGLES_TOTAL.load(Ordering::Relaxed)));
    // `P10.31-j` — la dernière cause servie est celle de l'ensemble fermé, ou la phrase fixe ; jamais le texte du moteur.
    scheduler.insert(
        "ticks_aveugles".into(),
        json!(TICKS_AVEUGLES
            .lock()
            .map(|m| {
                m.iter()
                    .map(|(k, (n, c))| (k.clone(), json!({ "n": n, "derniere_cause": cause_servie_d_un_tick_aveugle(c) })))
                    .collect::<serde_json::Map<String, Value>>()
            })
            .unwrap_or_default()),
    );
    // `P10.31-j` — les ticks aveugles par transaction orpheline, par leur cause (ensemble fermé d'une clé).
    let mut par_cause = serde_json::Map::new();
    par_cause.insert(
        crate::bilan_de_tick::CAUSE_TRANSACTION_ORPHELINE.into(),
        json!(TICKS_AVEUGLES_PAR_TRANSACTION_ORPHELINE_TOTAL.load(Ordering::Relaxed)),
    );
    scheduler.insert("ticks_aveugles_par_cause".into(), Value::Object(par_cause));
    // `P10.33-h` — les envois d'alerte qu'un canal n'a pas pris (par genre, dernière cause) et les alertes remises nulle part.
    scheduler.insert("envois_d_alerte_refuses_total".into(), json!(ENVOIS_D_ALERTE_REFUSES_TOTAL.load(Ordering::Relaxed)));
    scheduler.insert("envois_d_alerte_refuses".into(), Value::Object(ventilation_servie(&ENVOIS_D_ALERTE_REFUSES)));
    scheduler.insert("alertes_sans_aucun_envoi_pris_total".into(), json!(ALERTES_SANS_AUCUN_ENVOI_PRIS_TOTAL.load(Ordering::Relaxed)));
    scheduler.insert("alertes_hors_de_tout_canal_total".into(), json!(ALERTES_HORS_DE_TOUT_CANAL_TOTAL.load(Ordering::Relaxed)));
    scheduler.insert(
        "alertes_hors_de_tout_canal".into(),
        json!(ALERTES_HORS_DE_TOUT_CANAL.lock().unwrap_or_else(|e| e.into_inner()).clone()),
    );
    // `P10.32-x` — la sentinelle des règles éteintes en défaut (compte non écrit, non relu, alerte de cécité non écrite).
    scheduler.insert(
        "defauts_de_la_sentinelle_de_cecite_total".into(),
        json!(DEFAUTS_DE_LA_SENTINELLE_DE_CECITE_TOTAL.load(Ordering::Relaxed)),
    );
    scheduler.insert(
        "defauts_de_la_sentinelle_de_cecite".into(),
        json!(DEFAUTS_DE_LA_SENTINELLE_DE_CECITE.lock().unwrap_or_else(|e| e.into_inner()).clone()),
    );
    // `P10.26-d` — les gestes dus des passes de fond que la base n'a pas validés, par geste (tenus par le module qui juge
    // les transactions).
    crate::comptes_de_transaction::poser_les_gestes_de_fond_non_valides(&mut scheduler);
    // P10.7-x — LA TABLE PARCOURUE EST DÉRIVÉE DU REGISTRE (`boucles_publiees`), plus une liste écrite :
    // une passe qui publie est servie le jour où elle publie. Clés BRUTES ici ; c'est l'exposition
    // Prometheus qui les réduit à son alphabet.
    for passe in crate::bilan_de_tick::boucles_publiees() {
        crate::bilan_de_tick::poser_bilan(&mut scheduler, &format!("{passe}_abandons"), crate::bilan_de_tick::dernier(passe).as_ref());
    }
    // P10.7-n — AVEC QUOI LA DÉTECTION PAR INDICATEURS TOURNE, sous la convention `S32` : le nombre
    // n'apparaît QUE s'il a été lu, et l'objet est vide tant qu'aucun rechargement n'a eu lieu (l'axe
    // Prometheus s'en déduit plus bas, et ne s'imprime alors pas du tout — sans quoi il accuserait un
    // démon qui vient de démarrer).
    let mut detection = serde_json::Map::new();
    if let Some(m) = ioc_reload_dernier(db_path) {
        m.poser_dans(&mut detection, "cache_indicateurs");
    }
    let mut sortie = json!({
        "ts": now_ts,
        "version": env!("CARGO_PKG_VERSION"),
        "schema_version": schema_version.en_json(),
        "uptime_s": (now_ts - START_TS.load(Ordering::Relaxed)).max(0),
        "process": process,
        "http": {
            "requests_total": HTTP_REQUESTS_TOTAL.load(Ordering::Relaxed),
            "responses_5xx_total": HTTP_5XX_TOTAL.load(Ordering::Relaxed),
        },
        "ingest": ingest,
        "search": { "requests_total": SEARCH_TOTAL.load(Ordering::Relaxed), "p50_ms": p50, "p95_ms": p95, "samples": lat_n },
        "scheduler": scheduler,
        // `P10.27-h`, `P10.27-y` — les `BEGIN` refusés sur l'écrivain et les transactions orphelines vues par la sonde.
        "transactions": crate::comptes_de_transaction::comptes_de_transaction_json(),
        "detection": detection,
        "db": db,
        "host": hote,
        "posture": posture,
        "components": components,
    });
    // `P10.20-b` — `alerts_open` est posé à la racine HORS du littéral : un littéral oblige à produire
    // une valeur dans tous les cas. La racine est une carte triée (serde_json sans `preserve_order`),
    // donc l'ordre d'insertion ne change rien au corps nominal.
    let mut racine_alertes = serde_json::Map::new();
    match &alerts_open {
        mesure_environnement::Mesure::Lue(n) => {
            racine_alertes.insert("alerts_open".into(), json!(n));
        }
        non_lu => non_lu.poser_dans(&mut racine_alertes, "alerts_open"),
    }
    // `P10.20-b` — `schema_version` vaut `null` quand rien n'a été lu, et l'aveu NOMMÉ dit laquelle des
    // trois causes. Rien n'est ajouté sur le chemin nominal : le corps y ressort byte-identique.
    if let Some(obj) = sortie.as_object_mut() {
        obj.extend(racine_alertes);
        schema_version.poser_l_aveu(obj);
    }
    sortie
}

/// `P10.20-b` — UN COMPTE LU EN BASE, EN DEUX ISSUES ET SANS VALEUR PAR DÉFAUT : la valeur lue (zéro
/// compris, et c'est alors un VRAI zéro), ou l'aveu nommé — cause `source_illisible`, détail qui dit ce
/// qui n'a pas été lu et la valeur calme qu'il ne faut PAS y lire.
///
/// `P10.31-j` — le détail est servi à tout lecteur (`<clé>_detail` des métriques, détail du composant `detection`) : il
/// dit que le texte du moteur est au journal, où il part une fois par cause et par base (`au_journal`, propre au site ;
/// le compte est relu à chaque lecture, sur la base du tenant du lecteur), la ligne nommant la base.
fn compte_lu_ou_avoue(
    lecture: Result<i64, rusqlite::Error>,
    quoi: &str,
    calme: &str,
    base: &str,
    au_journal: &crate::bilan_de_tick::DetailAuJournalParBase,
) -> mesure_environnement::Mesure<i64> {
    match lecture {
        Ok(n) => {
            au_journal.oublier(base);
            mesure_environnement::Mesure::Lue(n)
        }
        Err(e) => {
            au_journal.dire(base, &format!("{quoi} de la base {base} : {e}"));
            mesure_environnement::Mesure::Illisible {
                cause: mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
                detail: format!("{quoi} NON LU ({}) : ce n'est PAS {calme}", crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL),
            }
        }
    }
}

/// `P10.31-j` — LA VENTILATION DE LA BASE TELLE QUE LES MÉTRIQUES LA SERVENT. Une mesure refusée porte sa cause (clé
/// stable) et, à la place de sa phrase (texte du moteur, chemin de la base), une phrase fixe ; la phrase entière est
/// écrite au journal par le tick lent qui a tenté la mesure (`ventilation_serie::tour`, une ligne par tentative).
pub(crate) const VENTILATION_NON_MESUREE_SERVIE: &str = "ventilation de la base non mesurée (détail au seul journal du démon)";
fn ventilation_servie_sans_detail(mut ventilation: Value) -> Value {
    if ventilation["mesuree"] == json!(false) {
        if let Some(objet) = ventilation.as_object_mut() {
            objet.insert(
                "detail".into(),
                json!(VENTILATION_NON_MESUREE_SERVIE),
            );
        }
    }
    ventilation
}

fn prom_line(out: &mut String, name: &str, typ: &str, help: &str, value: String) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {typ}\n{name} {value}\n"));
}

/// Exposition Prometheus TEXTE (content-type text/plain; version=0.0.4). Uniquement des compteurs/jauges —
/// aucune étiquette porteuse de PII (les seules étiquettes sont des constantes : version/schema, composant,
/// quantile). Dérivé de `gather_json` pour une source de vérité unique.
pub(crate) fn gather_prom(conn: &Connection, spool: &str, db_path: &str, schema_version: &crate::handlers::system::VersionDeSchema, disk_warn_pct: u8) -> String {
    let j = gather_json(conn, spool, db_path, schema_version, disk_warn_pct);
    let mut o = String::with_capacity(2048);
    prom_line(&mut o, "plume_up", "gauge", "1 si le daemon sert des requêtes", "1".into());
    // build info en étiquettes constantes (motif Prometheus build_info).
    o.push_str("# HELP plume_build_info Version applicative et version de schéma (étiquettes constantes)\n");
    o.push_str("# TYPE plume_build_info gauge\n");
    o.push_str(&format!(
        "plume_build_info{{version=\"{}\",schema=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION"), schema_version.etiquette_prometheus()
    ));
    let g = |o: &mut String, name: &str, typ: &str, help: &str, ptr: &str| {
        if let Some(v) = j.pointer(ptr) {
            let s = if v.is_f64() { format!("{:.3}", v.as_f64().unwrap_or(0.0)) } else { v.to_string() };
            prom_line(o, name, typ, help, s);
        }
    };
    // S32 — L'INDICATEUR DE LISIBILITÉ D'UNE MESURE D'ENVIRONNEMENT, à côté d'une série de valeur qui
    // est ABSENTE quand elle n'a pas été lue (c'est `g()` qui l'omet : il n'imprime que ce qu'il
    // trouve). DÉRIVÉ du verdict écrit par `gather_json`, jamais recalculé : la jauge et le champ JSON
    // ne peuvent pas diverger. Les deux ensemble, parce qu'une série absente ne distingue pas « la
    // lecture a échoué » d'un scrape manqué, et qu'un indicateur seul laisserait le zéro en place.
    // CARDINALITÉ : l'étiquette `cause` ne prend ses valeurs que dans `CAUSES` (6 clés fermées), et une
    // seule à la fois puisque les cas sont exclusifs -> au plus 6 séries de sortie par jauge, 1 en régime.
    let lisible = |o: &mut String, nom: &str, quoi: &str, ptr_verdict: &str, ptr_cause: &str| {
        let mot = j.pointer(ptr_verdict).and_then(|v| v.as_str()).unwrap_or(mesure_environnement::VERDICT_ILLISIBLE);
        let cause = j.pointer(ptr_cause).and_then(|v| v.as_str()).unwrap_or(mesure_environnement::CAUSE_SOURCE_ILLISIBLE);
        o.push_str(&mesure_environnement::exposition_prom_lisible(nom, quoi, mot, cause));
    };
    // `P10.20-b` — LA LISIBILITÉ D'UN COMPTE DE LA BASE (`compte_lu_ou_avoue`). Son corps nominal ne porte
    // QUE la valeur (byte-identique à avant) : la valeur présente sans verdict se lit donc « lu », le
    // verdict servi l'emporte quand il existe, et RIEN des deux se lit « illisible » — jamais un vert
    // déduit d'un silence.
    let lisible_compte = |o: &mut String, nom: &str, quoi: &str, ptr_valeur: &str| {
        let verdict = j.pointer(&format!("{ptr_valeur}_verdict")).and_then(|v| v.as_str());
        let lu_sans_verdict = verdict.is_none() && j.pointer(ptr_valeur).is_some();
        let mot = if lu_sans_verdict { mesure_environnement::VERDICT_LU } else { verdict.unwrap_or(mesure_environnement::VERDICT_ILLISIBLE) };
        let cause = j.pointer(&format!("{ptr_valeur}_cause")).and_then(|v| v.as_str()).unwrap_or(if lu_sans_verdict {
            mesure_environnement::CAUSE_AUCUNE
        } else {
            mesure_environnement::CAUSE_SOURCE_ILLISIBLE
        });
        o.push_str(&mesure_environnement::exposition_prom_lisible(nom, quoi, mot, cause));
    };
    g(&mut o, "plume_process_cpu_seconds_total", "counter", "Temps CPU cumulé du process (s)", "/process/cpu_seconds");
    g(&mut o, "plume_process_resident_memory_bytes", "gauge", "RSS du process (octets)", "/process/rss_bytes");
    lisible(&mut o, "plume_process_mesure_lisible", "la mesure processeur/mémoire du processus", "/process/verdict", "/process/cause");
    prom_line(&mut o, "plume_process_start_time_seconds", "gauge", "Horodatage de démarrage (unix s)", START_TS.load(Ordering::Relaxed).to_string());
    g(&mut o, "plume_http_requests_total", "counter", "Requêtes HTTP servies", "/http/requests_total");
    g(&mut o, "plume_http_responses_5xx_total", "counter", "Réponses 5xx", "/http/responses_5xx_total");
    g(&mut o, "plume_ingest_events_total", "counter", "Events ingérés depuis le démarrage", "/ingest/events_total");
    g(&mut o, "plume_ingest_files_total", "counter", "Fichiers spool consommés", "/ingest/files_total");
    g(&mut o, "plume_ingest_events_1h", "gauge", "Events ingérés sur la dernière heure (rollup)", "/ingest/events_1h");
    lisible_compte(&mut o, "plume_ingest_events_1h_lisible", "le débit d'ingest de la dernière heure (table event_rollup)", "/ingest/events_1h");
    g(&mut o, "plume_spool_queue_files", "gauge", "Fichiers en attente dans le spool", "/ingest/queue_depth");
    lisible(&mut o, "plume_spool_queue_lisible", "la profondeur de la file d'ingest", "/ingest/queue_depth_verdict", "/ingest/queue_depth_cause");
    g(&mut o, "plume_push_zero_map_total", "counter", "Batches push acceptés mais mappés à 0 event (misconfig source push)", "/ingest/push_zero_map_total");
    g(&mut o, "plume_ingest_field_preempted_total", "counter", "Renommages de champ déclarés par un parseur client et TUS par une clé déjà posée par le producteur (P4.12-f ; ventilation par clé : /api/metrics ingest.fields_preempted)", "/ingest/field_preempted_total");
    g(&mut o, "plume_ingest_events_without_src_ip_total", "counter", "Événements indexés sans adresse source alors que leur nature en admet une (santé, configuration, exécution locale exclues), invisibles des règles par entité (P4.12-b ; ventilation par source dans /api/metrics ingest.sources_without_src_ip)", "/ingest/events_without_src_ip_total");
    g(&mut o, "plume_ingest_csv_header_lines_total", "counter", "Lignes d'en-tête d'export CSV reconnues par une étape csv d'un parseur déclaratif, laissées sans capture (P3.10-a)", "/ingest/csv_header_lines_total");
    // `S31` — les barrières de durabilité du spool. Les DEUX premières montent ENSEMBLE (une publication
    // durable en prend une de chaque) ; un écart entre elles, ou `echec` qui grimpe, signale un 2xx qui
    // n'est plus adossé à une barrière — le seul signal disponible sur les quatre surfaces à contrat
    // étranger, dont le corps de réponse ne peut pas porter de champ `durable`.
    g(&mut o, "plume_ingest_evenements_d_acces_non_ecrits_total", "counter", "Événements d'accès auto-ingérés (échec d'authentification, verrouillage, refus d'autorisation) que la base n'a PAS pris : la détection ne les verra pas (P10.20-z ; ventilation par genre avec la dernière cause dans /api/metrics ingest.evenements_d_acces_non_ecrits)", "/ingest/evenements_d_acces_non_ecrits_total");
    g(&mut o, "plume_acces_operateur_non_traces_total", "counter", "Accès opérateur cross-tenant (lecture ou break-glass) dont le maillon du journal de contrôle ou l'événement posé dans la base du tenant visité n'a PAS été écrit ; l'accès n'est servi que si l'autre trace l'est, sinon il est refusé (P10.21-g, P10.21-p ; ventilation par trace avec la dernière cause dans /api/metrics ingest.acces_operateur_non_traces)", "/ingest/acces_operateur_non_traces_total");
    // `P10.30-d` (reste `scim_token.last_used`) — lu à l'atomique, comme les comptes du ban natif : un scrape ne coûte
    // rien à la base. Toujours servi (0 en mode 0 : aucun jeton SCIM n'y est lu).
    prom_line(&mut o, "plume_scim_last_used_non_ecrits_total", "counter", "Écritures de la date d'usage d'un jeton SCIM (scim_token.last_used) que la base n'a PAS prises depuis le démarrage ; l'authentification a été servie, seule la date d'usage est périmée (P10.30-d)", crate::scim::SCIM_LAST_USED_NON_ECRITS.load(Ordering::Relaxed).to_string());
    // `P10.30-d` (reste du frein du second facteur) — lu à l'atomique, comme le compte ci-dessus. Toujours servi (0 tant
    // qu'aucun frein n'a été posé depuis le démarrage).
    prom_line(&mut o, "plume_frein_du_second_facteur_declenchements_total", "counter", "Déclenchements du frein par compte du second facteur depuis le démarrage : un code faux qui atteint le seuil pose un délai (connexion, activation ou désactivation) ; compté même quand l'événement plume-auth lockout qui le porte n'est pas écrit (P10.30-d)", crate::handlers::frein_du_second_facteur::DECLENCHEMENTS_DU_FREIN_DU_SECOND_FACTEUR.load(Ordering::Relaxed).to_string());
    g(&mut o, "plume_spool_barriere_fichier_total", "counter", "Barrières fsync(fichier) prises avant le renommage du spool", "/ingest/spool_barriere_fichier_total");
    g(&mut o, "plume_spool_barriere_repertoire_total", "counter", "Barrières fsync(répertoire) prises après le renommage du spool", "/ingest/spool_barriere_repertoire_total");
    g(&mut o, "plume_spool_barriere_echec_total", "counter", "Barrières de durabilité du spool REFUSÉES par le noyau", "/ingest/spool_barriere_echec_total");
    g(&mut o, "plume_search_requests_total", "counter", "Recherches interactives servies", "/search/requests_total");
    // quantiles de latence de recherche (résumé pré-calculé côté serveur).
    let (p50, p95, _) = search_quantiles();
    o.push_str("# HELP plume_search_latency_ms Latence des recherches interactives (ms)\n# TYPE plume_search_latency_ms summary\n");
    o.push_str(&format!("plume_search_latency_ms{{quantile=\"0.5\"}} {p50}\n"));
    o.push_str(&format!("plume_search_latency_ms{{quantile=\"0.95\"}} {p95}\n"));
    g(&mut o, "plume_scheduler_rule_ticks_total", "counter", "Ticks du scheduler de règles", "/scheduler/rule_ticks_total");
    g(&mut o, "plume_scheduler_rollup_ticks_total", "counter", "Ticks de la boucle de rollup", "/scheduler/rollup_ticks_total");
    g(&mut o, "plume_scheduler_ticks_aveugles_total", "counter", "Tours de balayage de fond suspendus ou interrompus : liste de travail non lue (rien fait ce tour-ci), marqueur d'escalade refusé après la notification (le tour s'arrête là), ou marqueur d'alerte refusé avant tout envoi (rien n'est envoyé pour elle, les suivantes sont traitées) (P10.7-f, P10.33-h ; ventilation par balayage avec la dernière cause dans /api/metrics scheduler.ticks_aveugles)", "/scheduler/ticks_aveugles_total");
    // `P10.31-j` — LA MÊME FAMILLE, SÉPARÉE PAR CAUSE. La série d'avant reste servie sous son nom, sans étiquette ; celle-ci
    // ne compte que les tours dont la cause est dans l'ensemble fermé (une clé : la transaction orpheline sur l'écrivain),
    // dérivée du JSON comme le reste.
    let cause_orpheline = crate::bilan_de_tick::CAUSE_TRANSACTION_ORPHELINE;
    if let Some(n) = j.pointer(&format!("/scheduler/ticks_aveugles_par_cause/{cause_orpheline}")) {
        o.push_str(&format!(
            "# HELP plume_scheduler_ticks_aveugles_par_cause_total Tours de balayage de fond rendus aveugles, par cause, pour \
             les causes d'un ensemble fermé : transaction orpheline sur l'écrivain (rien n'est écrit par la famille, la \
             transaction n'est pas annulée) ; les autres causes sont la différence avec plume_scheduler_ticks_aveugles_total \
             (P10.31-j ; compte du processus, ni par tenant ni par environnement)\n\
             # TYPE plume_scheduler_ticks_aveugles_par_cause_total counter\n\
             plume_scheduler_ticks_aveugles_par_cause_total{{cause=\"{cause_orpheline}\"}} {n}\n"
        ));
    }
    g(&mut o, "plume_scheduler_envois_d_alerte_refuses_total", "counter", "Envois d'alerte qu'un canal de notification n'a pas pris, sans renvoi (P10.33-h ; ventilation par genre de canal avec la dernière cause dans /api/metrics scheduler.envois_d_alerte_refuses)", "/scheduler/envois_d_alerte_refuses_total");
    g(&mut o, "plume_scheduler_alertes_sans_aucun_envoi_pris_total", "counter", "Alertes dont aucun des canaux visés n'a pris l'envoi, comptées une fois par alerte, sans renvoi (P10.33-h)", "/scheduler/alertes_sans_aucun_envoi_pris_total");
    g(&mut o, "plume_scheduler_alertes_hors_de_tout_canal_total", "counter", "Alertes non silencées qu'aucun canal ne visait (aucun canal activé, aucun routé, ou tous au-dessus de leur sévérité), comptées une fois par alerte (P10.33-h ; ventilation par raison dans /api/metrics scheduler.alertes_hors_de_tout_canal)", "/scheduler/alertes_hors_de_tout_canal_total");
    g(&mut o, "plume_scheduler_defauts_de_la_sentinelle_de_cecite_total", "counter", "Règles abandonnées dont la sentinelle n'a pas pu consigner l'abandon ou poser l'alerte de cécité au seuil (P10.32-x ; ventilation par genre dans /api/metrics scheduler.defauts_de_la_sentinelle_de_cecite)", "/scheduler/defauts_de_la_sentinelle_de_cecite_total");
    // `P10.26-d`, `P10.27-h`, `P10.27-y` — LES REFUS DE TRANSACTION, qui n'étaient dits qu'au journal. Rendu par le module
    // qui TIENT les compteurs (nommage, `# HELP` = documentation d'exploitation, cardinalité fermée des causes), dérivé de
    // `j` : la série et la clé JSON ne peuvent pas diverger.
    o.push_str(&crate::comptes_de_transaction::exposition_prom(&j));
    // P4.1-r — PAR BOUCLE DE FOND : les abandons du dernier tick (jauge, ABSENTE tant que la boucle n'a
    // pas tické, ou quand le tick a été AVEUGLE) et la lisibilité du bilan à côté, comme pour toute
    // mesure de `S32`. `g()` n'imprime que ce qu'il trouve : l'absence EST le message, la jauge
    // `…_lisible{cause}` dit pourquoi.
    // P10.7-x — DÉRIVÉ DU REGISTRE, plus d'une liste écrite : `retention` et `overlays` publiaient un
    // bilan que cette boucle-ci ne parcourait pas. Le POINTEUR JSON porte la clé BRUTE (un pointeur
    // n'a pas d'alphabet contraint) ; le NOM DE MÉTRIQUE passe par `nom_de_serie`, parce qu'un nom
    // invalide fait rejeter le relevé ENTIER. Effet de bord voulu : la table ne contient que des clés
    // PUBLIÉES, donc le verdict existe toujours — l'ancienne table nommait les six boucles dès le boot
    // et `lisible()`, ne trouvant pas leur verdict, les accusait toutes d'un tick AVEUGLE.
    for passe in crate::bilan_de_tick::boucles_publiees() {
        let serie = crate::bilan_de_tick::nom_de_serie(passe);
        let jeton = crate::bilan_de_tick::jeton_de_pointeur(passe);
        g(
            &mut o,
            &format!("plume_scheduler_{serie}_abandons"),
            "gauge",
            &format!("Éléments dus ABANDONNÉS au dernier passage de « {passe} » (non évalués, ou évalués sans que leur alerte ou leur état soit écrit)"),
            &format!("/scheduler/{jeton}_abandons"),
        );
        lisible(
            &mut o,
            &format!("plume_scheduler_{serie}_bilan_lisible"),
            &format!("le bilan du dernier passage de « {passe} » (0 = passage AVEUGLE : sa liste d'éléments dus n'a pas pu être lue)"),
            &format!("/scheduler/{jeton}_abandons_verdict"),
            &format!("/scheduler/{jeton}_abandons_cause"),
        );
    }
    // P10.7-n — AVEC QUOI LA DÉTECTION PAR INDICATEURS TOURNE. Les DEUX séries sont conditionnées à
    // l'existence du verdict : `lisible()` retombe sur « illisible » quand il ne trouve pas son
    // pointeur, ce qui accuserait d'un jeu PÉRIMÉ un démon dont le cache n'a simplement jamais été
    // rechargé. « Pas encore » se dit par l'ABSENCE des deux séries, jamais par une accusation.
    if j.pointer("/detection/cache_indicateurs_verdict").is_some() {
        g(&mut o, "plume_ioc_cache_indicateurs", "gauge",
            "Indicateurs RÉELLEMENT en service dans le cache de correspondance à l'ingest (ABSENT si le dernier rechargement a échoué)",
            "/detection/cache_indicateurs");
        lisible(&mut o, "plume_ioc_cache_lisible",
            "le dernier rechargement du cache d'indicateurs (0 = la table `ioc` n'a pas pu être lue ENTIÈREMENT : \
             le jeu précédent est CONSERVÉ et la détection continue dessus, mais il vieillit)",
            "/detection/cache_indicateurs_verdict", "/detection/cache_indicateurs_cause");
    }
    g(&mut o, "plume_db_size_bytes", "gauge", "Taille de la base (db + wal, octets)", "/db/size_bytes");
    lisible(&mut o, "plume_db_size_lisible", "la taille de la base", "/db/size_bytes_verdict", "/db/size_bytes_cause");
    lisible(
        &mut o,
        "plume_host_identity_lisible",
        "l'identité de cet hôte — elle décide quelles actions de réponse CIBLÉES s'exécutent localement ; \
         illisible, les actions ciblées ne sont plus réclamées ici (les non ciblées le restent)",
        "/host/identity_verdict",
        "/host/identity_cause",
    );
    // VENTILATION PAR POSTE — servie depuis le CACHE du tick lent, jamais recalculée ici (un scrape ne
    // peut pas déclencher 35 s de parcours dbstat). Le rendu N'EST PAS passé par `g()` : ce helper
    // n'imprime que ce qu'il trouve, mais il ne sait pas dire « refusé » — or ici l'ABSENCE des jauges
    // d'octets EST le message quand la comptabilité n'a pas fermé. Cf. `ventilation_serie`.
    o.push_str(&ventilation_serie::exposition_prom(&ventilation_serie::derniere(), now()));
    // P7.8-a — LA BORNE INTERACTIVE, PAR ROUTE : attente du permit et travail permit en main SÉPARÉS
    // (un total confond les deux et désigne le mauvais levier), plus la saturation. Rendu par le module
    // qui TIENT les compteurs, jamais réécrit ici : la cardinalité (plafonnée) et le nommage ont un seul
    // auteur. Lecture d'atomiques uniquement — un scrape ne coûte rien à la base.
    o.push_str(&crate::semaphore_interactif::exposition_prom());
    // P10.11-a — LE COÛT COMPOSÉ D'UNE REQUÊTE : l'attente du permit PLUS celle du verrou de la
    // connexion partagée, en SEAUX (une moyenne masque une exposition rare et concentrée, et un p99
    // aussi — mesuré) et en MAXIMUM, plus le temps pendant lequel une passe de vieillissement était
    // en cours. Rendu JUSTE APRÈS la série par route : c'est là que les deux termes de la
    // composition se lisent l'un sous l'autre. Lecture d'atomiques uniquement. Ce que la série NE
    // DIT PAS voyage dans son `# HELP`, pas seulement dans un commentaire de source.
    o.push_str(&crate::attente_serie::exposition_prom());
    // P10.9-a — USAGE DES INDEX, PAR INDEX ET PAR CLASSE DE CONSOMMATEUR. Lecture d'atomiques
    // uniquement (un scrape ne coûte rien à la base) ; cardinalité bornée par le plafond du registre
    // × l'énumération FERMÉE des classes. Rendu par le module qui TIENT les compteurs : le texte de
    // ce que la série NE PROUVE PAS part dans son `# HELP`, donc sous les yeux de qui lit le verdict.
    // Chaîne VIDE tant qu'aucun plan n'a été lu -> observatoire éteint = `/metrics` inchangé.
    o.push_str(&crate::index_usage::observatoire().exposition_prom());
    g(&mut o, "plume_alerts_open", "gauge", "Alertes ouvertes (status=new)", "/alerts_open");
    lisible_compte(&mut o, "plume_alerts_open_lisible", "le nombre d'alertes ouvertes (table alert)", "/alerts_open");
    // BAN NATIF HTTP — la BORNE et son SATURATION. Lu depuis le store live en mémoire (aucune requête SQL :
    // un scrape ne doit rien coûter à la base). `store_tronque=1` dit que des bans posés en base ne sont PAS
    // enforcés faute de place : c'est l'alerte à câbler, une borne muette ne valant pas mieux qu'aucune borne.
    prom_line(&mut o, "plume_netban_entries", "gauge", "IP bloquées par le ban natif HTTP (store live)", netban_cache().read().len().to_string());
    prom_line(&mut o, "plume_netban_cap", "gauge", "Plafond du store live du ban natif (entrées)", NETBAN_CACHE_CAP.to_string());
    prom_line(&mut o, "plume_netban_store_tronque", "gauge", "1 si la base porte plus de bans que le store live n'en charge", u8::from(netban_store_tronque()).to_string());
    // P10.20-b — ce que le chargement a dû JUGER, et ses refus : jusqu'ici au seul journal dédupliqué.
    prom_line(&mut o, "plume_netban_lignes_ip_illisibles", "gauge", "Lignes net_ban sautées faute d'IP lisible en texte, au dernier chargement réussi (ne bloquent rien) ; 0 ne prouve pas qu'un chargement a eu lieu", netban_lignes_ip_illisibles().to_string());
    prom_line(&mut o, "plume_netban_lignes_echeance_illisible", "gauge", "Lignes net_ban à échéance illisible tenues bloquées sans échéance, au dernier chargement réussi ; ne dit pas lesquelles ni si une levée est en cours", netban_lignes_echeance_illisible().to_string());
    prom_line(&mut o, "plume_netban_chargements_refuses_total", "counter", "Chargements du store net_ban refusés depuis le démarrage (après un chargement réussi, le cache garde son dernier bon instantané ; avant, aucun ban n'est appliqué) ; n'indique pas depuis quand le cache est figé", netban_chargements_refuses().to_string());
    // santé par composant : jauge 1/0.5/0 (V/J/R) étiquetée par composant (constantes).
    o.push_str("# HELP plume_component_up Santé par composant (1=vert, 0.5=jaune, 0=rouge)\n# TYPE plume_component_up gauge\n");
    if let Some(cs) = j.get("components").and_then(|c| c.as_array()) {
        for c in cs {
            if let Some(name) = c.get("component").and_then(|s| s.as_str()) {
                let st = c.get("state").and_then(|s| s.as_str()).unwrap_or("red");
                o.push_str(&format!("plume_component_up{{component=\"{name}\"}} {}\n", health_score(st)));
            }
        }
    }
    // EXERCICE DE RESTAURATION (P8.3-a) — DÉRIVÉ de l'entrée de composant ci-dessus, jamais recalculé :
    // deux calculs de la même chose finissent par diverger, et c'est alors la jauge qui ment.
    //
    // `overdue` EST LA JAUGE SUR LAQUELLE UNE ALERTE SE CÂBLE : elle vaut 1 quand aucun exercice n'a
    // JAMAIS eu lieu, quand le dernier a vieilli au-delà de son âge maximal, et quand le seul exercice
    // enregistré portait sur une archive symétrique alors que la reprise réelle passera par l'escrow.
    // Les DEUX autres jauges sont ABSENTES tant qu'aucun exercice n'a eu lieu, et cette absence est le
    // message : publier `age_seconds 0` ferait lire « restauré à l'instant » là où il faut lire « jamais
    // restauré ». C'est la même règle que la ventilation par poste — une jauge qui ne sait pas se taire
    // finit par affirmer.
    if let Some(c) = j.get("components").and_then(|a| a.as_array()).and_then(|a| {
        a.iter().find(|c| c.get("component").and_then(|s| s.as_str()) == Some(crate::exercice_de_restauration::COMPOSANT))
    }) {
        prom_line(&mut o, "plume_restore_drill_overdue", "gauge",
            "1 si un exercice de restauration est dû (jamais fait, périmé, ou mené hors du chemin d'escrow)",
            u8::from(c.get("overdue").and_then(Value::as_bool).unwrap_or(true)).to_string());
        if let Some(ts) = c.get("last_success_ts").and_then(Value::as_i64) {
            prom_line(&mut o, "plume_restore_drill_last_success_timestamp_seconds", "gauge",
                "Horodatage du dernier exercice de restauration réussi (unix s ; absent = jamais)", ts.to_string());
        }
        if let Some(age) = c.get("age_s").and_then(Value::as_i64) {
            prom_line(&mut o, "plume_restore_drill_age_seconds", "gauge",
                "Âge du dernier exercice de restauration réussi (s ; absent = jamais)", age.to_string());
        }
    }
    // COPIE HORS SITE — DÉRIVÉE de l'entrée de composant, jamais recalculée. Les DEUX jauges sont
    // ABSENTES tant que rien n'est établi (copie non déclarée, attestation refusée, suivi désactivé) :
    // `overdue 0` dirait « à jour » et `age_seconds 0` « copié à l'instant » sur une copie dont plume ne
    // sait rien. L'alerte se câble donc sur `overdue == 1` ET sur `plume_component_up{component=
    // "copie_hors_site"} < 1`, qui vaut 0.5 pour une copie non déclarée, refusée ou périmée (le suivi
    // désactivé est `idle`, donc 1, et le détail nomme le réglage).
    if let Some(c) = j.get("components").and_then(|a| a.as_array()).and_then(|a| {
        a.iter().find(|c| c.get("component").and_then(|s| s.as_str()) == Some(crate::copie_hors_site::COMPOSANT))
    }) {
        if let Some(en_retard) = c.get("overdue").and_then(Value::as_bool) {
            prom_line(&mut o, "plume_offsite_copy_overdue", "gauge",
                "1 si la dernière copie hors site attestée a dépassé son âge maximal (absent = rien d'établi)",
                u8::from(en_retard).to_string());
        }
        if let Some(age) = c.get("age_s").and_then(Value::as_i64) {
            prom_line(&mut o, "plume_offsite_copy_age_seconds", "gauge",
                "Âge de la dernière copie hors site attestée (s ; absent = rien d'établi)", age.to_string());
        }
    }
    o
}

/// `P10.31-j` — LE COMPTE DES TICKS AVEUGLES DU FIL QUI LES DÉCLARE, pour les témoins seuls. Hors des témoins : une
/// fonction vide, sans état ni branche. Sous les témoins (module suivant), chaque `compter_un_tick_aveugle` est aussi
/// noté dans un compte PAR FIL : `TICKS_AVEUGLES` est un compte de processus que les témoins parallèles de `cargo test`
/// font bouger ensemble, si bien qu'un témoin ne pouvait y lire que « monte » ; un tick joué sur le fil du témoin s'y
/// lit « +1 », et un double compte s'y voit. Les deux modules vivent EN FIN DE FICHIER (l'instrument de fraîcheur tient
/// pour zone de test tout ce qui suit le premier attribut de test du fichier).
#[cfg(not(test))]
mod ticks_aveugles_de_ce_fil {
    #[inline(always)]
    pub(super) fn noter(_balayage: &'static str, _cause: &str) {}
}

/// `P10.31-j` — le compte par fil, sous les témoins : (balayage, cause) -> nombre de ticks aveugles déclarés par CE fil.
#[cfg(test)]
pub(crate) mod ticks_aveugles_de_ce_fil {
    thread_local! {
        static COMPTE_DE_CE_FIL: std::cell::RefCell<std::collections::BTreeMap<(&'static str, String), u64>> =
            const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
    }

    pub(crate) fn noter(balayage: &'static str, cause: &str) {
        COMPTE_DE_CE_FIL.with(|m| *m.borrow_mut().entry((balayage, cause.to_string())).or_insert(0) += 1);
    }

    /// Les ticks aveugles que CE fil a déclarés sous (balayage, cause) depuis son départ.
    pub(crate) fn compte(balayage: &'static str, cause: &str) -> u64 {
        COMPTE_DE_CE_FIL.with(|m| m.borrow().get(&(balayage, cause.to_string())).copied().unwrap_or(0))
    }
}

/// LE COMPTE « ÉCRIT SANS ADRESSE SOURCE » DU FIL QUI INGÈRE, pour les témoins seuls (même patron que
/// `ticks_aveugles_de_ce_fil`). Hors des témoins : une fonction vide, sans état ni branche. Sous les témoins,
/// chaque ligne comptée par `compter_un_evenement_sans_adresse_source` est aussi notée PAR FIL :
/// `SOURCES_SANS_ADRESSE` est un compte de processus que les témoins parallèles de `cargo test` font bouger
/// ensemble sous les mêmes noms de capteurs (`sudo`, `sshd`, `auditd`…), si bien qu'un delta nul y était une
/// course ; une ingestion jouée sur le fil du témoin s'y lit exactement.
#[cfg(not(test))]
mod sans_adresse_de_ce_fil {
    #[inline(always)]
    pub(super) fn noter(_source: &str) {}
}

/// Le compte par fil, sous les témoins : source -> lignes comptées sans adresse par CE fil.
#[cfg(test)]
pub(crate) mod sans_adresse_de_ce_fil {
    thread_local! {
        static COMPTE_DE_CE_FIL: std::cell::RefCell<std::collections::BTreeMap<String, u64>> =
            const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
    }

    pub(crate) fn noter(source: &str) {
        COMPTE_DE_CE_FIL.with(|m| *m.borrow_mut().entry(source.to_string()).or_insert(0) += 1);
    }

    /// Les lignes que CE fil a comptées sans adresse sous `source` depuis son départ.
    pub(crate) fn compte(source: &str) -> u64 {
        COMPTE_DE_CE_FIL.with(|m| m.borrow().get(source).copied().unwrap_or(0))
    }
}
