//! Moteur de règles de détection (P4) + CRUD règles/parseurs : comparateur `cmp_op`, compilation
//! `rule_sql`/`eval_value`, ordonnanceur `run_due_rules`, normalisation MITRE `norm_mitre`, garde
//! SQL brut `raw_sql_allowed`, validation `validate_detection_content`, suppression gérée
//! `delete_managed_row*`, CRUD règles/parseurs et tests (`rule_test`/`rule_test_adhoc`/`parser_test`/
//! `parser_reparse`). Extrait de main.rs (refactor split #25 — byte-identique).
use crate::*;
use crate::handlers::transaction_validee::{
    ouvrir_la_transaction_du_geste, ouvrir_sa_transaction, refuser_le_geste_non_valide, rendre_apres_validation, signaler_une_transaction_ouverte_hors_de_tout_geste, valider_la_transaction,
};
use crate::detection_aveugle::AbandonDEvaluation;
use rusqlite::OptionalExtension;

// ---------- moteur de règles de détection (P4) ----------
pub(crate) fn cmp_op(a: f64, op: &str, b: f64) -> bool {
    match op {
        ">" => a > b, ">=" => a >= b, "<" => a < b, "<=" => a <= b,
        "==" | "=" => (a - b).abs() < 1e-9, "!=" => (a - b).abs() >= 1e-9,
        _ => false,
    }
}
/// COMPILATION D'UNE REQUÊTE DE RÈGLE — chemin SYSTÈME (ordonnanceur / validation / overlays).
///
/// ⚠️ AUCUN MASQUE. Réservé aux chemins qui n'ont PAS d'appelant : `run_due_rules`, `run_advanced_rules`,
/// `run_playbooks`, `run_risk_rules`, `eval_correlation`, la validation de contenu et l'import Sigma. Une
/// surface HTTP qui compile la requête d'un UTILISATEUR et lui RENVOIE le résultat NE DOIT PAS passer ici :
/// elle passe par `rule_sql_for_caller` (qui exige `AuthUser` et applique le masque #45). Cette séparation
/// est DÉFENDUE par la garde statique `sec_ff_no_unmasked_compile_in_caller_scoped_surfaces`.
pub(crate) fn rule_sql(query: &str, is_soql: bool, window_s: i64) -> Result<String, String> {
    // Masque VIDE = chemin système. `soql_to_sql_masked_x` court-circuite sur un jeu vide et retombe
    // EXACTEMENT sur `soql_to_sql_x` (cf. `EventStore::soql_to_sql_masked`) -> SQL byte-identique.
    rule_sql_masked(query, is_soql, window_s, &guatx_core::soql::FieldMaskSet::new())
}
/// Corps PARTAGÉ (unique) de la compilation d'une requête de règle : la SEULE variable est le jeu de
/// masques. Toute porte de compilation de règle passe ici -> impossible d'avoir deux sémantiques de fenêtre
/// ou de placeholder entre le chemin système et le chemin appelant. `P11.25-g` : le corps est porté par
/// `rule_sql_masked_a_l_instant`, ici ancré à `now()`.
fn rule_sql_masked(query: &str, is_soql: bool, window_s: i64, masks: &guatx_core::soql::FieldMaskSet) -> Result<String, String> {
    rule_sql_masked_a_l_instant(query, is_soql, window_s, now(), masks)
}
/// `P11.25-g` — LA MÊME COMPILATION, ANCRÉE À UN INSTANT DONNÉ (chemin SYSTÈME, aucun masque) : la requête de preuves
/// d'une règle (`preuves_d_alerte`) est compilée à l'instant du tir qui lève l'alerte (`alert.ts`), pour que la fenêtre
/// que ses preuves disent soit celle de cet instant. Même corps, même substitution de fenêtre que `rule_sql`.
pub(crate) fn rule_sql_a_l_instant(query: &str, is_soql: bool, window_s: i64, instant: i64) -> Result<String, String> {
    rule_sql_masked_a_l_instant(query, is_soql, window_s, instant, &guatx_core::soql::FieldMaskSet::new())
}
fn rule_sql_masked_a_l_instant(query: &str, is_soql: bool, window_s: i64, instant: i64, masks: &guatx_core::soql::FieldMaskSet) -> Result<String, String> {
    let from = if window_s > 0 { instant - window_s } else { 0 };
    // SÉCURITÉ — AUCUNE exclusion self/opérateur sur le chemin DÉTECTION : les règles doivent TOUT
    // voir, y compris une attaque venant de l'IP opérateur (machine opérateur compromise). On NE
    // substitue donc PAS `__OPERATOR_EXCL__` / `__SELF_EXCL__` ici (cf. la compilation des panneaux pour les
    // PANNEAUX d'affichage seuls). Un éventuel placeholder résiduel dans une règle deviendrait du SQL
    // invalide -> visible au test/PREPARE, jamais un angle mort silencieux.
    // FILTRE ENVIRONNEMENT (#2d) : TOUJOURS None ici — la DÉTECTION est tenant-wide (D7) : une règle
    // s'évalue sur TOUS les environnements du tenant (une attaque sur staging doit alerter). Jamais d'env.
    if is_soql { soql_to_sql_masked_x(query, from, 0, None, masks) } else { Ok(substituer_les_marqueurs_de_fenetre(query, from, 0)) }
}

/// #45 — UNIQUE PORTE DE COMPILATION D'UNE REQUÊTE DE RÈGLE POUR UN APPELANT IDENTIFIÉ.
///
/// POURQUOI ELLE EXISTE (et pourquoi elle prend `st`+`au` et non un `FieldMaskSet` déjà résolu) : les
/// surfaces de TEST / DRY-RUN de détection (`/api/rule-test`, `/api/rules/{id}/test`,
/// `/api/playbooks/{id}/test`) sont EDITOR+ et RENVOIENT le résultat de la requête à l'appelant. Compilées
/// par la porte SYSTÈME (`rule_sql`, sans masque), elles étaient un ORACLE : `search src_ip=10.0.0.6 |
/// stats count` répondait `value=2` là où `search src_ip=9.9.9.9` répondait `value=0` — un bit de la valeur
/// d'un champ que le rôle ne peut PAS voir, à volonté (et pour un playbook, la valeur EN CLAIR dans
/// `targets`). C'est la famille exacte de l'incident « un viewer exfiltrait les hash par du SQL brut ».
/// La garde n'est donc PAS « ajouter search_mask_guard sur /api/rule-test » : c'est de rendre le masque
/// INSÉPARABLE de la compilation quand un appelant existe. `effective_masks` est résolu ICI, jamais par le
/// handler -> une surface ne peut pas l'oublier : soit elle a un `AuthUser` et passe par cette porte, soit
/// elle n'a pas d'appelant et n'est pas une surface d'appelant.
///
/// MODE 0 / aucun field-filter -> `masks` VIDE -> SQL BYTE-IDENTIQUE à `rule_sql` (invariant prouvé par
/// `sec_ff_caller_compile_is_byte_identical_in_mode0`).
///
/// SQL BRUT (`is_soql=false`) : opaque, le masque est INJECTABLE nulle part et la surface ne renvoie qu'un
/// scalaire (un masquage post-requête n'aurait aucun sens). Dès qu'un masque est actif pour l'appelant ->
/// REFUS fail-closed. Masque vide -> comportement inchangé (le seul cas en mode 0).
pub(crate) fn rule_sql_for_caller(st: &AppState, au: &AuthUser, query: &str, is_soql: bool, window_s: i64) -> Result<String, String> {
    let masks = effective_masks(&req_db_path(st, au), &au.role, &au.tenant, au.env_filter());
    if !is_soql && !masks.is_empty() {
        return Err("dry-run d'une requête SQL BRUTE interdit : un field-filter est actif pour votre rôle et le masque ne peut pas être appliqué à du SQL opaque (utilisez GXQL)".into());
    }
    rule_sql_masked(query, is_soql, window_s, &masks)
}

/// #45 — GARDE-ORACLE des surfaces de DRY-RUN qui n'ont PAS de porte de compilation propre : le GXQL y est
/// compilé DANS l'évaluateur PARTAGÉ avec l'ordonnanceur (`eval_correlation`, `eval_baseline`), qui doit
/// rester tenant-wide et NON masqué (D7 : une corrélation ne doit pas devenir aveugle parce qu'un rôle est
/// restreint). On ne peut donc pas y injecter le masque sans dégrader la DÉTECTION ; on garde la SURFACE :
///   (1) chaque requête fournie doit COMPILER SOUS LE MASQUE de l'appelant -> tout prédicat sur un champ
///       masqué est rejeté par le cœur (fin de l'oracle par nombre de lignes) ;
///   (2) tout champ que la surface RENVOIE EN CLAIR (clé de corrélation, champ d'entité/valeur d'une
///       baseline) doit être NON masqué pour l'appelant -> fin de l'exfiltration directe des valeurs.
/// VIDE (mode 0 / admin sans règle) -> `Ok(())` immédiat, AUCUN changement de comportement.
pub(crate) fn caller_dryrun_guard(st: &AppState, au: &AuthUser, queries: &[&str], returned_fields: &[&str], window_s: i64) -> Result<(), String> {
    let masks = effective_masks(&req_db_path(st, au), &au.role, &au.tenant, au.env_filter());
    if masks.is_empty() {
        return Ok(()); // mode 0 : chemin STRICTEMENT inchangé
    }
    for f in returned_fields.iter().filter(|f| !f.is_empty()) {
        if masks.get(f).is_some() {
            return Err(format!("dry-run interdit : le champ « {f} » est RENVOYÉ par cette surface et il est masqué pour votre rôle (un champ que vous ne pouvez pas voir ne peut pas être restitué ni sondé)"));
        }
    }
    for q in queries {
        rule_sql_masked(q, true, window_s, &masks)?;
    }
    Ok(())
}
// ======================================================================================
// LE LIEN DE RECHERCHE D'UNE ALERTE DE RÈGLE (P11.1-a) — UNE seule construction, dérivée de la
// requête de la règle et de sa fenêtre d'évaluation.
// ======================================================================================

/// Ce qu'une alerte de règle ouvre dans l'Explore : la requête DONT la règle a agrégé le résultat, sur
/// la fenêtre EXACTE sur laquelle elle l'a fait. Le compte de l'alerte se reproduit en exécutant ce lien.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LienDeRecherche {
    pub(crate) query: String,
    pub(crate) is_soql: bool,
    pub(crate) from: i64,
    pub(crate) to: i64,
}

impl LienDeRecherche {
    pub(crate) fn to_json(&self) -> Value {
        json!({ "query": self.query, "is_soql": self.is_soql, "from": self.from, "to": self.to })
    }
}

/// Un étage `stats` qui REND UN SCALAIRE : une ou plusieurs agrégations, sans `by`. C'est l'étage que
/// le moteur réduit à une valeur (`eval_value_budget` lit la dernière colonne de la première ligne) ;
/// le RETIRER rend les lignes sur lesquelles cette valeur a été calculée.
fn etage_stats_scalaire(etage: &str) -> bool {
    let mut toks = etage.split_whitespace();
    let Some(verbe) = toks.next() else { return false };
    if !verbe.eq_ignore_ascii_case("stats") {
        return false;
    }
    let reste: Vec<&str> = toks.collect();
    !reste.is_empty() && !reste.iter().any(|t| t.eq_ignore_ascii_case("by"))
}

/// Le lien d'une alerte de règle. `query`/`is_soql` = la requête TELLE QU'ELLE A COMPTÉ (recopiée dans
/// `alert.detail` à la levée) ; `window_s` = la fenêtre de la règle ; `ts` = l'instant de l'évaluation
/// qui a levé ou rafraîchi l'alerte (`alert.ts`).
///
/// FENÊTRE. `rule_sql` évalue sur `[ts - window_s, +∞)` à l'instant `ts` : le lien borne donc
/// `[ts - window_s, ts]` (bornes incluses dans le SQL émis), sans marge — une marge « pour voir
/// l'événement de bord » rendait le lien PLUS LARGE que le compte, par construction, sur toutes les règles.
///
/// REQUÊTE. GXQL : on retire le DERNIER étage s'il est un `stats` scalaire (`| stats count`,
/// `| stats max(value)`) ; ce qui reste est l'ensemble que cet étage a réduit — les événements appariés
/// pour `search … | stats count`, les GROUPES retenus pour `search … | stats dc(x) by k | where … |
/// stats count` (l'ancien lien ne gardait que la tête `search …` : il rendait tous les événements, pas
/// les groupes comptés). Sans étage scalaire terminal, la requête entière est le lien : la valeur de
/// l'alerte est la dernière colonne de sa première ligne, et c'est ce résultat qu'on montre.
/// SQL BRUT : opaque, aucun étage à isoler — le lien est le SQL lui-même, fenêtre substituée ; la porte
/// « SQL brut = admin » de l'Explore s'applique telle quelle.
pub(crate) fn lien_de_recherche_de_regle(query: &str, is_soql: bool, window_s: i64, ts: i64) -> LienDeRecherche {
    let from = if window_s > 0 { ts - window_s } else { 0 };
    let to = ts;
    if !is_soql {
        let q = substituer_les_marqueurs_de_fenetre(query, from, to);
        return LienDeRecherche { query: q, is_soql: false, from, to };
    }
    let mut etages = guatx_core::soql::soql_split_pipes(query);
    let q = if etages.len() >= 2 && etages.last().map(|e| etage_stats_scalaire(e)).unwrap_or(false) {
        etages.pop();
        etages.join(" | ")
    } else {
        query.trim().to_string()
    };
    LienDeRecherche { query: q, is_soql: true, from, to }
}

/// P11.13-a — LA REQUÊTE D'UNE RÈGLE, RENDUE RÉUTILISABLE PAR UN PANNEAU. Une règle ne porte pas une
/// requête de tableau : elle porte une requête qui REND UN SCALAIRE, comparé à son seuil. Recopiée telle
/// quelle dans un panneau, elle affiche un nombre nu là où l'analyste attend les lignes qui l'ont produit.
///
/// LA DÉRIVATION EXISTE DÉJÀ ET N'EST PAS RÉÉCRITE : c'est celle de `lien_de_recherche_de_regle`
/// (`P11.1-a`), qui retire le dernier étage quand c'est un `stats` scalaire. Elle n'était exposée que sur
/// `/api/alerts` — donc atteignable seulement depuis une alerte DÉJÀ levée, jamais depuis la règle
/// elle-même. La rendre ici est le geste manquant, pas un second mécanisme.
///
/// LE SQL BRUT NE PASSE PAS PAR LA MÊME PORTE, ET C'EST MESURÉ. Le lien d'alerte SUBSTITUE `__FROM__` /
/// `__TO__` par les bornes de l'évaluation : un panneau construit dessus figerait sa fenêtre pour
/// toujours. Or un panneau substitue lui-même ces marqueurs à chaque rendu (cf. `rollups.rs`). La
/// requête brute est donc rendue INTACTE, marqueurs compris — c'est ce qui la rend réutilisable.
pub(crate) fn requete_reutilisable_de_regle(query: &str, is_soql: bool) -> String {
    if !is_soql {
        return query.trim().to_string();
    }
    // `window_s`/`ts` à zéro : pour du GXQL cette fonction ne touche pas aux bornes, elle ne fait que
    // retirer l'étage scalaire terminal. Les passer serait suggérer qu'une fenêtre est transportée.
    lien_de_recherche_de_regle(query, true, 0, 0).query
}

/// Exécute la requête et renvoie la dernière colonne de la 1re ligne comme nombre. DURCISSEMENT 3b —
/// l'ÉVALUATION passe par run_query -> connexion du pool LECTURE SEULE (SQLITE_OPEN_READ_ONLY +
/// `PRAGMA query_only=ON`, cf read_conn_open) + garde `stmt.readonly()` dans run_query_ex : une règle ne
/// peut donc QUE lire (jamais muter/ATTACH/écrire), même en SQL brut. Idem pour run_playbooks (run_query).
pub(crate) fn eval_value(db_path: &str, sql: &str) -> Option<f64> {
    // budget AUTO (5 s) — conservé pour les appelants historiques (rule_test / sigma e2e).
    eval_value_budget(db_path, sql, query_budget_ms())
}
/// Comme `eval_value` mais avec un budget-temps EXPLICITE. `None` distingue TROIS cas indissociables du
/// point de vue scalaire mais tous des ÉCHECS d'évaluation : requête en erreur (SQL invalide / colonne
/// absente / UDF regexp qui rejette un motif > 512 c.), watchdog de budget dépassé (`run_query_ex` renvoie
/// Err « interrompue »), ou résultat non numérique. Le CHEMIN DÉTECTION (run_due_rules) l'appelle avec le
/// budget INTERACTIF (défaut 60 s) et NON le budget auto 5 s : une corrélation brute
/// `search source=web status>=500 | stats count by src_ip | where count>10 | stats count`, évaluée EN
/// PARALLÈLE avec toutes les autres règles dues sur une base SQLCipher volumineuse, peut franchir 5 s ->
/// watchdog -> Err -> None. run_due_rules NE convertit PLUS ce None en 0.0 « tout va bien » (cf. la garde
/// d'échec) : sinon une erreur/timeout transitoire RÉSOUDRAIT une détection réelle = angle mort SILENCIEUX
/// que le dry-run (rule_test, isolé, qui SURFACE l'erreur « évaluation échouée ») ne montrait jamais.
/// La projection en `Option` de `detection_aveugle::evaluer_valeur_de_regle`, pour les appelants qui
/// n'ont pas d'usage de la CAUSE de l'abandon. L'ordonnanceur des règles simples, lui, la conserve.
pub(crate) fn eval_value_budget(db_path: &str, sql: &str, budget_ms: u64) -> Option<f64> {
    crate::detection_aveugle::evaluer_valeur_de_regle(db_path, sql, budget_ms).ok()
}
/// CONCURRENCE ORDONNANCEUR (#detect) — nombre MAX de règles évaluées EN PARALLÈLE par `run_due_rules`.
/// Miroir de la discipline `PLUME_QUERY_CONCURRENCY` (=3) : chaque éval déchiffre SQLCipher sur sa propre
/// connexion read-only ; sur le pod 2 cœurs / 2 Gio, lancer TOUTES les règles dues d'un coup (~35 threads)
/// sature le CPU -> les corrélations lourdes (21/22 : `stats count by src_ip | where …`) franchissent le
/// budget -> Err -> éval en échec. Borner à N règle CE dépassement à la RACINE (les scans lourds finissent
/// DANS le budget et TIRENT) au lieu de ne compter que sur un budget plus large. Défaut 3, env
/// `PLUME_DETECT_CONCURRENCY` (>=1). `PLUME_QUERY_CONCURRENCY` n'est PAS réutilisé : l'ordonnanceur n'emprunte
/// pas le sémaphore async du chemin interactif (fil dédié, hors runtime tokio) -> réglage indépendant.
pub(crate) fn detect_concurrency() -> usize {
    std::env::var("PLUME_DETECT_CONCURRENCY").ok().and_then(|v| v.parse().ok()).filter(|&n: &usize| n > 0).unwrap_or(3)
}
/// S7 — L'IMPUTATION DES RÈGLES QUI TIRENT, en parallélisme BORNÉ et HORS VERROU D'ÉCRITURE.
///
/// UNE requête de plus par TIR (jamais par évaluation) : le jeu est restreint à `qui_tire`, qui vaut
/// l'ensemble VIDE dans le cas nominal d'un balayage où rien ne franchit son seuil — l'ordonnanceur ne
/// paie donc rien tant qu'il n'y a rien à imputer. Le tranchage réutilise `detect_concurrency` (le MÊME
/// plafond que la phase 2, pas un second réglage à tenir) : au plus N connexions de lecture en vol.
/// Un worker EMPOISONNÉ est simplement ABSENT de la carte -> l'appelant pose l'inconnu NOMMÉ, jamais un
/// silence. `due` est la liste telle que la phase 1 l'a lue : c'est elle qui porte `is_soql` et
/// `window_s`, que la phase 2 ne recopie pas.
/// `P11.25-g` — le onzième membre est la requête de preuves de la règle (`rule.evidence_query`, '' = aucune) ; le
/// douzième dit si un épisode de la règle est déjà ouvert (une alerte porte sa clé `rule-{id}`) : ses preuves ne sont
/// alors pas relues, l'`INSERT OR IGNORE` de la phase 3 n'en écrirait rien.
type RegleDue = (i64, String, String, bool, String, f64, i64, i64, String, String, String, bool);
fn imputations_des_regles_qui_tirent(
    db_path: &str,
    due: &[RegleDue],
    qui_tire: &std::collections::HashSet<i64>,
    cc: usize,
) -> HashMap<i64, String> {
    let mut out: HashMap<i64, String> = HashMap::new();
    if qui_tire.is_empty() {
        return out;
    }
    let tirs: Vec<&RegleDue> = due.iter().filter(|d| qui_tire.contains(&d.0)).collect();
    for chunk in tirs.chunks(cc.max(1)) {
        let part: Vec<(i64, String)> = std::thread::scope(|s| {
            chunk
                .iter()
                .map(|(id, _name, query, is_soql, _op, _th, _sev, window_s, _mitre, _population, _preuves, _ouvert)| {
                    s.spawn(move || (*id, imputer_alerte_de_regle(db_path, query, *is_soql, *window_s)))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });
        out.extend(part);
    }
    out
}

/// Évalue les règles dues (enabled + intervalle écoulé) -> alerte si le seuil est franchi.
///
/// REND SON BILAN (`P4.1-r`) : `Illisible` si la liste des règles dues n'a pas pu être lue — le tick
/// est alors AVEUGLE et le planificateur le publie, au lieu de marquer un tick « vert » qui n'a rien
/// évalué ; `Lue(n)` sinon, `n` étant le nombre de règles dues ABANDONNÉES (ligne indécodable,
/// compilation refusée, évaluation en échec) ou évaluées sans que tout ce qui suit soit écrit (alerte de
/// tir refusée, écriture d'état refusée : `P10.32-x`, une règle, un abandon). Chacune est re-tentée au
/// prochain intervalle (dès le tick suivant quand son alerte de tir a été refusée), comme
/// avant ; ce qui change est qu'elle est comptée — et, depuis `P3.9-a`, CONSIGNÉE PAR RÈGLE avec sa
/// cause (`detection_aveugle`) : au seuil dérivé de son intervalle, une règle abandonnée à répétition
/// lève une alerte de cécité, résolue à sa première évaluation réussie.
/// `P4.12-h` — UN ÉPISODE OUVERT RE-NOTIFIE QUAND SA VALEUR A AU MOINS DOUBLÉ depuis la dernière
/// notification : un état stable (la valeur oscille autour du seuil) ne re-notifie jamais, un épisode
/// qui change de nature (le compte bondit) le fait, et le nombre de notifications d'un épisode est
/// borné par le logarithme de sa croissance. La référence est la valeur retenue par le NOTIFICATEUR
/// (`notified_value`), pas celle de l'ouverture : chaque notification repose la barre.
pub(crate) const FACTEUR_DE_RENOTIFICATION: f64 = 2.0;

/// `P10.27-z` — POINT D'INJECTION DES TÉMOINS (compilé en test seulement) : appelé entre l'évaluation et les écritures
/// de `run_due_rules`, sur le fil appelant, pour y ouvrir une transaction orpheline et juger la sonde reprise.
/// Le point vaut `sans_crochet` hors des témoins : un appel SANS alternative, aucune branche ne peut y abandonner quoi
/// que ce soit (un `if let Some(f)` y était lu, à juste titre, comme une branche d'échec muette).
#[cfg(test)]
pub(crate) fn sans_crochet(_db: &Arc<Mutex<Connection>>) {}
#[cfg(test)]
thread_local! {
    pub(crate) static AVANT_LES_ECRITURES_DU_TICK: std::cell::Cell<fn(&Arc<Mutex<Connection>>)> = const { std::cell::Cell::new(sans_crochet) };
}

pub(crate) fn run_due_rules(db: &Arc<Mutex<Connection>>, db_path: &str) -> crate::bilan_de_tick::BilanDeTick {
    let now_ts = now();
    let mut abandonnees = 0u32;
    // mitre porté en queue du tuple -> hérité par l'alerte (mesure de couverture de détection, purple-team)
    let due: Vec<RegleDue> = {
        let conn = db.lock();
        // `P10.27-g` — LA SONDE : ce tick tient le verrou de l'écrivain hors de tout geste, toutes les 20 s et pour chaque
        // tenant. Une transaction qu'il y trouve ouverte a été laissée par un geste qui a rendu la main ; elle est dite
        // et comptée. `P10.27-z` — et le tick se DÉCLARE AVEUGLE : ce qu'il écrirait partirait dans cette transaction,
        // invisible de toute autre connexion ; il n'évalue ni n'écrit rien, et ne l'annule pas (décision de l'exploitant).
        if signaler_une_transaction_ouverte_hors_de_tout_geste(&conn, "tick de détection") {
            return crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline(crate::bilan_de_tick::BOUCLE_REGLES, "règles");
        }
        // #24 (RBA) : les règles en MODE RISK (risk_score>0) sont exclues ICI — elles ne lèvent PAS d'alerte
        // scalaire par tir ; elles CONTRIBUENT du risque via run_risk_rules (« instead of »). COALESCE défensif
        // (colonne ADDITIVE v80, défaut 0). MODE 0 : aucune règle risk -> risk_score=0 partout -> sélection
        // STRICTEMENT IDENTIQUE à l'historique (le prédicat est vrai pour toutes les règles normales).
        // #48/#53 : les règles « avancées » (fenêtre de suppression / throttle-by-field / per-result) sont
        // EXCLUES ICI et traitées par `run_advanced_rules` (isolé, comme les règles risk `risk_score>0`). En
        // mode 0 ces colonnes valent 0/'' -> le prédicat est TOUJOURS vrai -> sélection STRICTEMENT identique
        // à l'historique (aucune règle avancée -> byte-identique).
        let mut stmt = match conn.prepare(
            "SELECT id,name,query,is_soql,op,threshold,severity,window_s,COALESCE(mitre,''),COALESCE(population,''),COALESCE(evidence_query,''), \
                    EXISTS(SELECT 1 FROM alert WHERE alert.dedup = 'rule-' || rule.id) FROM rule \
             WHERE enabled=1 AND COALESCE(risk_score,0)=0 \
               AND COALESCE(suppress_window_s,0)=0 AND COALESCE(throttle_field,'')='' AND COALESCE(per_result,0)=0 \
               AND (last_run IS NULL OR ?1 - last_run >= interval_s)",
        ) {
            Ok(s) => s,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("règles", &e),
        };
        let rows = match stmt.query_map(params![now_ts], |r| {
            Ok((
                r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)? != 0,
                r.get::<_, String>(4)?, r.get::<_, f64>(5)?, r.get::<_, i64>(6)?, r.get::<_, i64>(7)?, r.get::<_, String>(8)?,
                r.get::<_, String>(9)?, r.get::<_, String>(10)?, r.get::<_, i64>(11)? != 0,
            ))
        }) {
            Ok(r) => r,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("règles", &e),
        };
        // Une ligne qui ne se décode pas est une règle qui ne sera PAS évaluée ce tick : comptée, jamais
        // sautée en silence (`.flatten()` la faisait disparaître sans même avancer `last_run`).
        let mut due = Vec::new();
        for r in rows {
            match r {
                Ok(x) => due.push(x),
                Err(_) => abandonnees += 1,
            }
        }
        due
    };
    // Phase 2 : évalue les règles dues en parallélisme BORNÉ (chaque eval = sa propre connexion lecture, WAL).
    // BACKPRESSURE (#detect) : au lieu de spawn N=len(due) threads d'un coup (~35 déchiffrements SQLCipher
    // concurrents qui saturaient les 2 cœurs -> corrélations lourdes hors budget -> Err -> angle mort), on
    // traite par TRANCHES de `detect_concurrency()` (défaut 3, miroir de query_sem) : au plus N évals en vol.
    // Le résultat est indépendant de l'ordre/tranchage (phase 3 écrit par id de règle) -> sémantique préservée.
    let cc = detect_concurrency();
    // `P4.12-g` — la population de calibrage de chaque règle due, pour dire au tir ce qui la déborde.
    let populations: HashMap<i64, String> = due.iter().map(|d| (d.0, d.9.clone())).collect();
    // Le VERDICT d'une évaluation : la valeur, ou l'abandon AVEC SA CAUSE (`P3.9-a`). Un seul `None`
    // fondait erreur de requête, budget dépassé, cellule non numérique et panique du fil ; la cause
    // est désormais conservée jusqu'à la phase 3, qui la consigne par règle.
    let mut results: Vec<(i64, String, String, f64, i64, i64, String, String, Result<f64, AbandonDEvaluation>)> =
        Vec::with_capacity(due.len());
    for chunk in due.chunks(cc) {
        let chunk_res: Vec<_> = std::thread::scope(|s| {
            let fils: Vec<_> = chunk.iter()
                .map(|(id, name, query, is_soql, op, threshold, severity, window_s, mitre, _population, _preuves, _ouvert)| {
                    s.spawn(move || match rule_sql(query, *is_soql, *window_s) {
                        // BUDGET INTERACTIF (pas le budget auto 5 s) : la détection est un balayage de FOND,
                        // hors lock d'écriture, sur sa propre connexion read-only -> tolère un scan brut de
                        // corrélation plus long. Le budget 5 s coupait ces scans sous charge parallèle -> None -> 0.0.
                        // succès -> valeur RÉELLE (comparée au seuil en phase 3). Un 0 GÉNUINE (la requête a
                        // tourné, agrégat=0) est un Ok(0.0) -> résout normalement. ÉCHEC D'ÉVAL (erreur SQL /
                        // watchdog budget / non-numérique) : Err(cause). On NE fabrique PAS un 0.0 « tout va
                        // bien » : la phase 3 re-planifie (re-tentera au prochain intervalle) SANS écrire
                        // last_value=0.0 NI résoudre une alerte ouverte, et CONSIGNE l'abandon par règle.
                        Ok(sql) => (*id, name.clone(), op.clone(), *threshold, *severity, *window_s, query.clone(), mitre.clone(),
                                    crate::detection_aveugle::evaluer_valeur_de_regle(db_path, &sql, query_budget_interactive_ms())),
                        Err(e) => (*id, name.clone(), op.clone(), *threshold, *severity, *window_s, query.clone(), mitre.clone(),
                                   Err(AbandonDEvaluation::compilation_refusee(&e))),
                    })
                })
                .collect();
            fils.into_iter()
                .zip(chunk.iter())
                // DURCISSEMENT (#25) : un worker EMPOISONNÉ (panic dans rule_sql/eval) ne doit PAS avorter
                // TOUT le balayage. On le traite comme un ÉCHEC D'ÉVAL ATTRIBUÉ À SA RÈGLE (la règle est
                // relue dans `chunk`, pas dans le fil qui a paniqué) : aucune alerte fabriquée, aucun
                // last_value=0.0 « tout clair », la règle re-tentée au prochain tick et son abandon consigné
                // avec sa cause. Même garantie fail-closed que les branches Err ci-dessus.
                .map(|(h, (id, name, query, _is_soql, op, threshold, severity, window_s, mitre, _population, _preuves, _ouvert))| {
                    h.join().unwrap_or_else(|_| {
                        (*id, name.clone(), op.clone(), *threshold, *severity, *window_s, query.clone(), mitre.clone(),
                         Err(AbandonDEvaluation::evaluateur_en_panne()))
                    })
                })
                .collect()
        });
        results.extend(chunk_res);
    }
    // Phase 2 bis (S7) — À QUOI LES ALERTES DE CE TIR SE RAPPORTENT. Calculée ICI, entre l'évaluation et
    // l'écriture : hors du verrou d'écriture (comme la phase 2) et SEULEMENT pour les règles qui vont
    // lever une alerte — le prédicat de tir est le MÊME que celui de la phase 3 (`cmp_op`), écrit une
    // fois et partagé, pour qu'une imputation ne puisse pas exister sans son alerte ni l'inverse.
    let qui_tire: std::collections::HashSet<i64> = results
        .iter()
        .filter(|(_, _, op, th, _, _, _, _, verdict)| verdict.as_ref().map_or(false, |val| cmp_op(*val, op, *th)))
        .map(|r| r.0)
        .collect();
    let imputations = imputations_des_regles_qui_tirent(db_path, &due, &qui_tire, cc);
    // Phase 2 ter (`P11.25-g`) — LES PREUVES DES RÈGLES QUI TIRENT ET QUI EN DÉCLARENT : même prédicat de tir que la
    // phase 3 (`qui_tire`), hors du verrou d'écriture, par le chemin de la règle (`preuves_d_alerte::lire_les_preuves`),
    // ancrées à `now_ts` — l'instant que l'`INSERT` de la phase 3 écrit dans `alert.ts`. Une règle sans requête de
    // preuves ('') ne lit rien et son alerte garde `evidence` NULL. UNE LECTURE PAR LEVÉE, pas par tir : sur un épisode
    // déjà ouvert à la phase 1 (`d.11`), le verdict ne serait pas écrit (l'`INSERT OR IGNORE` est sans effet et le
    // rafraîchissement ne touche pas `evidence`) — la lecture, aussi lourde que la règle, n'est pas faite.
    let preuves_des_tirs: HashMap<i64, crate::preuves_d_alerte::PreuvesDatees> = due
        .iter()
        .filter(|d| qui_tire.contains(&d.0) && !d.10.trim().is_empty() && !d.11)
        .map(|d| (d.0, crate::preuves_d_alerte::lire_les_preuves(db_path, &d.10, d.3, d.7, now_ts)))
        .collect();
    let preuves_declarees: std::collections::HashSet<i64> = due.iter().filter(|d| !d.10.trim().is_empty()).map(|d| d.0).collect();
    // Phase 3 : ecritures groupees sous un seul verrou
    #[cfg(test)]
    AVANT_LES_ECRITURES_DU_TICK.with(|h| (h.get())(db));
    let conn = db.lock();
    // `P10.27-z` — LA SONDE, REPRISE : l'évaluation (phase 2) a tourné hors du verrou, parfois des secondes ; un geste a
    // pu y laisser une transaction orpheline. Écrire maintenant la remplirait — même déclaration que la phase 1.
    // `P10.31-j` — l'aveu de la REPRISE (évaluation faite, rien d'écrit à cette reprise), pas celui de la phase 1.
    // `P10.31-j` — sans aucune règle due décodée, rien n'a été compilé ni évalué : la phrase le dit, au lieu de « après la
    // compilation ou l'évaluation ».
    if signaler_une_transaction_ouverte_hors_de_tout_geste(&conn, "tick de détection (écritures)") {
        if results.is_empty() {
            return crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline_aux_ecritures_sans_evaluation(crate::bilan_de_tick::BOUCLE_REGLES, "règles");
        }
        return crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline_aux_ecritures(crate::bilan_de_tick::BOUCLE_REGLES, "règles");
    }
    for (id, name, op, threshold, severity, _window_s, query, mitre, verdict) in results {
        let val = match verdict {
            Ok(val) => val,
            Err(abandon) => {
                // `P3.9-a` — COMPTÉ pour le bilan du tick (`P4.1-r`), et CONSIGNÉ par règle : re-planifiée
                // comme avant, son compte consécutif incrémenté, et l'alerte de cécité posée au seuil.
                abandonnees += 1;
                // `P10.32-x` — L'ISSUE DE LA CONSIGNATION EST LUE. Avant : `let _ =` — un compte refusé ou non relu, une
                // alerte de cécité non écrite au seuil (`alerte_posee: false`) ne laissaient de trace qu'au journal ; la
                // détection était éteinte ET la sentinelle qui devait le dire aussi. Chaque défaut est compté par genre
                // (`metrics::compter_les_defauts_de_la_sentinelle_de_cecite`, servi sous `/api/metrics` et en Prometheus) ;
                // la règle reste UN abandon au bilan du tick (déjà compté ci-dessus), une règle disparue n'est pas un défaut.
                let issue = crate::detection_aveugle::issue_de_consigner_abandon(&conn, id, &name, severity, now_ts, &abandon);
                crate::metrics::compter_les_defauts_de_la_sentinelle_de_cecite(issue.defaut_de_la_sentinelle());
                continue;
            }
        };
        // Évaluée : `last_run`/`last_value` comme avant, compte consécutif à zéro, épisode de cécité résolu.
        // `P10.20-b` (rang trois, famille Q3) — une écriture d'état REFUSÉE par le moteur (compte non remis à zéro,
        // alerte de cécité restée ouverte sur une règle saine) est COMPTÉE avec les abandons du tick : une règle, un
        // abandon, quel que soit le nombre d'écritures refusées pour elle. Chaque branche (tir, non-tir) rend l'issue de
        // `consigner_evaluation_reussie`, soldée UNE fois en fin de tour ; le refus de l'alerte de tir sort avant.
        // `P10.32-x` — pour une règle qui TIRE, l'état de la règle n'avance qu'APRÈS l'alerte : `last_run`,
        // `last_value`, le compte d'abandons, la résolution de cécité et `population_vue` ne sont écrits que si l'alerte
        // est écrite ou déjà ouverte.
        // Clé dedup STABLE par règle (PAS de bucket /window) -> une seule alerte+notif par épisode,
        // calquée sur check_heartbeats : INSERT OR IGNORE (no-op si déjà ouverte) + résolution au retour normal.
        let dedup = format!("rule-{id}");
        let tir = cmp_op(val, &op, threshold);
        let ecriture_refusee = if tir {
            let title = format!("{name} : {val} {op} {threshold}");
            // S7 — L'IMPUTATION, calculée en phase 2 bis. `unwrap_or_else` NE pose PAS la chaîne vide :
            // vide voudrait dire « alerte d'avant la migration » et ferait retomber le lecteur sur le
            // texte de la règle EN SILENCE. Un tir sans imputation calculable porte l'inconnu NOMMÉ.
            let sources = imputations.get(&id).cloned().unwrap_or_else(|| imputation_encoder(&[]));
            // `P4.12-g` — UNE POPULATION NEUVE SOUS CETTE RÈGLE EST DITE là où la règle se lit : les sources
            // imputées (déjà calculées, aucune requête de plus) HORS de la population de calibrage déclarée
            // sont écrites sur la règle (après l'alerte, `P10.32-x`) ; vide = aucune, ou aucune population déclarée.
            let hors_population = crate::population_de_calibrage::sources_hors_population(
                populations.get(&id).map(String::as_str).unwrap_or(""),
                &crate::imputation::imputation_decoder(&sources),
            );
            // l'alerte hérite du tag MITRE de la règle -> /api/coverage/detections joint sur `mitre`.
            // no-op si une alerte ouverte porte déjà la clé -> plus de renotif à chaque fenêtre.
            // `P10.20-b` (rang trois, famille Q3) — L'ALERTE D'ABORD, l'état de la règle ENSUITE : `Ok(1)` = écrite,
            // `Ok(0)` = épisode déjà ouvert sous la clé (entrée légitime, pas un refus), `Err` = refusée par le moteur
            // (disque plein, base en lecture seule, verrou, déclencheur) — détection perdue si on l'avale. Refusée :
            // RIEN de la règle n'est écrit (`P10.32-x`) — ni `last_fired` (il affirmerait un tir que personne ne peut
            // lire), ni `last_run`/`last_value`/compte d'abandons/résolution de cécité, ni `population_vue` ; la règle
            // est comptée abandonnée, une ligne de journal dit la cause du moteur (ni valeur ni requête), et elle reste
            // due : réévaluée dès le tick suivant, jusqu'à ce que son alerte entre.
            // `P11.25-g` — LES PREUVES PARTENT AVEC L'ALERTE, jamais à sa place : `evidence` = le verdict de la phase 2 ter
            // (NULL pour une règle qui n'en déclare pas). Des preuves non établies n'empêchent pas l'`INSERT`.
            let preuves = preuves_des_tirs.get(&id);
            let evidence: Option<String> = preuves.map(|p| p.en_json().to_string());
            let alerte_ecrite_a_ce_tir = match conn.execute(
                "INSERT OR IGNORE INTO alert(ts,rule,severity,title,detail,dedup,mitre,sources,current_value,basis,evidence) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![now_ts, format!("rule.{id}"), severity, title, query, dedup, mitre, sources, val, crate::fondement::Fondement::Regle.mot(), evidence],
            ) {
                Ok(n) => n > 0,
                Err(e) => {
                    eprintln!("[detection] WARN règle #{id} : l'alerte de son tir n'a pas pu être écrite ({e}) — la règle est comptée abandonnée ; ni last_fired, ni last_run, ni son compte d'abandons ne sont posés : elle est due dès le tick suivant");
                    abandonnees += 1; // une règle, un abandon
                    continue;
                }
            };
            // `P11.25-g` — une alerte LEVÉE à ce tir sans ses preuves le dit au journal : la règle et la cause fermée, ni
            // texte du moteur, ni requête, ni valeur. Rien pour un épisode déjà ouvert (aucune alerte levée à ce tir).
            let cause_des_preuves = if alerte_ecrite_a_ce_tir { preuves.and_then(|p| p.cause_non_etablie()) } else { None };
            // Une règle qui déclare des preuves, dont l'épisode était ouvert à la phase 1 (preuves non lues) et dont
            // l'alerte est pourtant levée à ce tir (l'épisode a été résolu entre la sélection et l'écriture) : l'alerte
            // part SANS preuves, et c'est dit au journal plutôt que tu.
            if alerte_ecrite_a_ce_tir && preuves.is_none() && preuves_declarees.contains(&id) {
                eprintln!("[detection] WARN règle #{id} : l'alerte de son tir est levée sans ses preuves — son épisode était ouvert quand le tick a choisi de ne pas les lire");
            }
            cause_des_preuves.into_iter().for_each(|cause| {
                eprintln!("[detection] WARN règle #{id} : l'alerte de son tir est levée sans ses preuves — leur lecture a échoué (cause {cause}) ; elles sont dites non établies sur l'alerte");
            });
            let mut refusee = !crate::detection_aveugle::consigner_evaluation_reussie(&conn, id, now_ts, val);
            // `P10.32-x` — LES ÉCRITURES D'APRÈS L'ALERTE SONT LUES, comme celles du jumeau `run_advanced_rules` : chacune est
            // tentée, chaque refus est dit (règle et cause du moteur ; ni valeur, ni requête, ni source) et la règle compte
            // UN abandon au bilan, quel que soit le nombre de refus. L'alerte de tir, elle, est écrite.
            // Un `Ok(0)` sur ces deux écritures : la règle n'existe plus, effacée entre la sélection et les écritures (le
            // verrou est relâché pendant l'évaluation, phase 2) ; rien à écrire, pas un défaut, non compté (même lecture
            // que `RegleAbsente` dans `issue_de_consigner_abandon`). Limite assumée : un déclencheur qui ignore l'écriture
            // (`RAISE(IGNORE)`) rend le même `Ok(0)`, il n'est ni distingué ni compté (témoins `ax4_` de
            // `statut_de_rapport_fenetre_de_dispatch_et_regle_effacee.rs`).
            if let Err(e) = conn.execute("UPDATE rule SET population_vue=?1 WHERE id=?2", params![hors_population.join(","), id]) {
                eprintln!("[detection] WARN règle #{id} : les sources vues hors de sa population n'ont pas pu être écrites ({e}) — l'alerte de son tir est écrite, la règle est comptée abandonnée");
                refusee = true;
            }
            if let Err(e) = conn.execute("UPDATE rule SET last_fired=?1 WHERE id=?2", params![now_ts, id]) {
                eprintln!("[detection] WARN règle #{id} : l'instant de son tir (last_fired) n'a pas pu être écrit ({e}) — l'alerte de son tir est écrite, la règle est comptée abandonnée");
                refusee = true;
            }
            // rafraîchit l'affichage (ts/valeur/sévérité — utile pour les gauges type CPU dont la valeur bouge).
            // `P4.12-h` : l'instant d'OUVERTURE est gardé (`opened_at` prend l'ancien `ts` une fois, puis
            // ne bouge plus — SQLite évalue les membres droits sur la ligne AVANT la mise à jour), et
            // `notified` n'est retouché QUE si la valeur a au moins doublé depuis la dernière notification :
            // un état stable ne re-notifie pas, un épisode qui change de nature si. S7 : l'imputation est
            // RAFRAÎCHIE ici aussi — sur un épisode déjà ouvert (l'INSERT ci-dessus est un no-op), une
            // SECONDE source devenue muette doit faire basculer SA pastille sans attendre la résolution.
            // `P10.33-h` — UN RAFRAÎCHISSEMENT QUI NE TOUCHE AUCUNE LIGNE EST JUGÉ. `INSERT OR IGNORE` rend `Ok(0)` pour un
            // épisode déjà ouvert, mais aussi quand la clé est tenue par une alerte qui n'est ni nouvelle ni prise en compte
            // (statut hors de `new`/`ack` sans clé libérée) ou quand la base ignore l'écriture : si le rafraîchissement ne
            // touche alors aucune ligne non plus, le tir n'est vu nulle part, et il passait pour un épisode rafraîchi.
            // Chaque bras dit ce que l'INSERT a rendu ; la règle compte UN abandon comme pour un refus.
            match conn.execute(
                "UPDATE alert SET opened_at=COALESCE(opened_at, ts), ts=?1, title=?2, severity=?3, sources=?5, current_value=?6, \
                 notified=CASE WHEN notified=1 AND notified_value IS NOT NULL AND ?6 >= ?7 * notified_value THEN 0 ELSE notified END \
                 WHERE dedup=?4 AND status IN ('new','ack')",
                params![now_ts, title, severity, dedup, sources, val, FACTEUR_DE_RENOTIFICATION],
            ) {
                Ok(0) if alerte_ecrite_a_ce_tir => {
                    eprintln!("[detection] WARN règle #{id} : l'alerte de son tir est écrite mais son rafraîchissement n'a touché aucune ligne — instant d'ouverture et re-notification ne sont pas posés, la règle est comptée abandonnée");
                    refusee = true;
                }
                Ok(0) => {
                    eprintln!("[detection] WARN règle #{id} : l'alerte de son tir n'est pas écrite (clé déjà tenue, ou écriture ignorée par la base) et aucune alerte ouverte sous sa clé n'a pris le rafraîchissement — ce tir peut n'être vu nulle part, la règle est comptée abandonnée");
                    refusee = true;
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[detection] WARN règle #{id} : son alerte ouverte n'a pas pu être rafraîchie ({e}) — valeur, sévérité, imputation et re-notification restent celles d'avant, la règle est comptée abandonnée");
                    refusee = true;
                }
            }
            refusee
        } else {
            let mut refusee = !crate::detection_aveugle::consigner_evaluation_reussie(&conn, id, now_ts, val);
            // retour SOUS le seuil -> résout l'alerte ouverte et libère la clé (ré-arme un futur épisode)
            // `P10.32-x` — une résolution REFUSÉE se dit et compte la règle (une alerte de tir reste ouverte sur une règle
            // revenue sous son seuil, et sa clé n'est pas libérée).
            if let Err(e) = conn.execute(
                "UPDATE alert SET status='resolved', dedup=NULL WHERE dedup=?1 AND status IN ('new','ack')",
                params![dedup],
            ) {
                eprintln!("[detection] WARN règle #{id} : son alerte n'a pas pu être résolue au retour sous le seuil ({e}) — elle reste ouverte et sa clé n'est pas libérée, la règle est comptée abandonnée");
                refusee = true;
            }
            refusee
        };
        if ecriture_refusee {
            abandonnees += 1; // une règle, un abandon
        }
    }
    crate::mesure_environnement::Mesure::Lue(abandonnees)
}

/// `P11.25-g` — la cause servie sous `evidence_query_non_lu` par `rules_list` pour une règle dont la requête de preuves
/// écrite n'est pas un texte UTF-8 (`evidence_query` vaut alors `null`).
pub(crate) const CAUSE_REQUETE_DE_PREUVES_ILLISIBLE: &str = "REQUÊTE DE PREUVES ILLISIBLE : la valeur écrite pour cette \
     règle n'est pas un texte UTF-8, elle n'est pas servie ; ce n'est pas une absence de requête de preuves.";

pub(crate) async fn rules_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    crate::req_conn!(st, au, conn);
    // `P10.7-f` (rang 2) — LE CATALOGUE DES RÈGLES EST ENTIER OU AVOUÉ. Avant : `Err(_) => Json({"rules": []})`
    // sur une préparation ratée, et `.map(|x| x.flatten().collect()).unwrap_or_default()` qui avalait une ligne
    // dont le mappeur échoue (cache de schéma du pool périmé rendant « no such table » au PREMIER pas —
    // `flatten-avale-no-such-table-au-premier-pas` —, colonne ajoutée par une migration que la connexion qui
    // sert ne voit pas encore, `population_vue` corrompue). C'EST DE LA DÉTECTION EN MOINS : la console de
    // détection est l'endroit où l'opérateur vérifie que SA règle existe et qu'elle est active ; une règle
    // avalée s'y lit « elle n'est pas là », et rien ne le contredit. Soldé en bloc ; sur échec, l'aveu prend la
    // forme du dépôt (`corps_de_liste_illisible`, `P10.7-z` : `rules` présente et VIDE, `error` nomme la cause)
    // — le même geste que le rang un a posé sur `tokens_list` et `roles_list`. `avertissement_overlay` reste
    // servi à côté : il est DÉRIVÉ du code, pas de la lecture, et le taire n'apprendrait rien de plus.
    let lues: rusqlite::Result<Vec<Value>> = conn
        .prepare("SELECT id,name,enabled,query,is_soql,op,threshold,severity,interval_s,window_s,last_run,last_value,last_fired,COALESCE(mitre,''),managed,COALESCE(compliance,''),COALESCE(suppress_window_s,0),COALESCE(throttle_field,''),COALESCE(per_result,0),COALESCE(population,''),COALESCE(population_vue,''),evidence_query FROM rule ORDER BY id")
        .and_then(|mut stmt| {
        stmt
        .query_map([], |r| {
            let mut regle = json!({
                "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "enabled": r.get::<_, i64>(2)? != 0,
                "query": r.get::<_, String>(3)?, "is_soql": r.get::<_, i64>(4)? != 0, "op": r.get::<_, String>(5)?,
                "threshold": r.get::<_, f64>(6)?, "severity": r.get::<_, i64>(7)?, "interval_s": r.get::<_, i64>(8)?,
                "window_s": r.get::<_, i64>(9)?, "last_run": r.get::<_, Option<i64>>(10)?,
                "last_value": r.get::<_, Option<f64>>(11)?, "last_fired": r.get::<_, Option<i64>>(12)?,
                // #38 : `compliance` = tags de cadre réglementaire (cadre[:contrôle], CSV) — à côté de `mitre`.
                "mitre": r.get::<_, String>(13)?, "managed": r.get::<_, i64>(14)?, "compliance": r.get::<_, String>(15)?,
                // #48 : réglages de tir avancé (0/''/false = mode historique).
                "suppress_window_s": r.get::<_, i64>(16)?, "throttle_field": r.get::<_, String>(17)?, "per_result": r.get::<_, i64>(18)? != 0,
                // `P4.12-g` : la population de calibrage déclarée, et les sources vues au dernier tir HORS d'elle.
                "population": r.get::<_, String>(19)?, "population_vue": r.get::<_, String>(20)?,
                // P11.13-a : la MÊME requête, rendue réutilisable par un panneau (étage scalaire terminal
                // retiré en GXQL, brut intact avec ses marqueurs de fenêtre). Dérivée par le démon pour
                // que la console n'ait rien à réécrire — et rendue à côté de `query`, jamais à sa place.
                "query_reutilisable": requete_reutilisable_de_regle(&r.get::<_, String>(3)?, r.get::<_, i64>(4)? != 0)
            });
            // `P11.25-g` — LA REQUÊTE DE PREUVES de la règle (`rule.evidence_query`), servie à côté de `query` et aux mêmes
            // lecteurs, sous le nom de sa colonne. La clé n'est posée QUE pour une règle qui en déclare une (NULL et '' =
            // aucune, comme à la levée) : la ligne d'une règle sans requête de preuves reste celle d'avant, à l'octet.
            // Une cellule qui n'est pas un texte UTF-8 (BLOB, texte mal encodé) est lue comme à l'envoi
            // (`preuves_d_alerte::lire_les_preuves_a_l_envoi`, `Some(None)`) : la règle reste servie, `evidence_query` vaut
            // `null` et `evidence_query_non_lu` nomme la cause ; ni son contenu, ni une absence. La liste entière n'échoue
            // plus sur cette seule colonne.
            let requete_de_preuves: Option<Option<&str>> = match r.get_ref(21)? {
                rusqlite::types::ValueRef::Null => None,
                rusqlite::types::ValueRef::Text(t) => Some(std::str::from_utf8(t).ok()),
                _ => Some(None),
            };
            match requete_de_preuves {
                None | Some(Some("")) => {}
                Some(Some(q)) => regle["evidence_query"] = json!(q),
                Some(None) => {
                    regle["evidence_query"] = Value::Null;
                    regle["evidence_query_non_lu"] = json!(CAUSE_REQUETE_DE_PREUVES_ILLISIBLE);
                }
            }
            Ok(regle)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()
        });
    // P11.5-d : L'AVERTISSEMENT D'OVERLAY EST SERVI ICI, UNE SEULE FOIS pour toute la liste — la console
    // ne le réécrit plus dans sa propre langue (les deux copies avaient déjà divergé, et c'est cette
    // copie-là qui affirmait « Seule la bascule actif/inactif survit »). Une fois par LISTE et non par
    // ligne : la phrase est identique pour toutes les règles managed=1, la répéter serait du poids réseau
    // pour rien.
    let avertissement = avertissement_overlay("Cette règle", "rule", 1);
    match lues {
        Ok(rows) => Json(json!({ "rules": rows, "avertissement_overlay": avertissement })),
        Err(_) => Json(crate::handlers::liste_bornee::corps_de_liste_illisible(
            json!({ "avertissement_overlay": avertissement }),
            "rules",
        )),
    }
}
// PURPLE — normalise/valide une technique MITRE ATT&CK : trim + casse haute, format ^T\d{4}(\.\d{3})?$
// (ex T1110, T1190.001). Vide -> Some("") (champ optionnel, non mappée). Format invalide -> None.
// Impl manuelle char-par-char pour ne PAS ajouter de dépendance regex sur ce chemin. Défense en
// profondeur : le front valide déjà, ici on normalise et on rejette proprement (sans 500).
pub(crate) fn norm_mitre(s: &str) -> Option<String> {
    let t = s.trim().to_uppercase();
    if t.is_empty() { return Some(String::new()); }
    let bytes = t.as_bytes();
    // 'T' + exactement 4 chiffres
    if bytes.first() != Some(&b'T') || bytes.len() < 5 { return None; }
    if !bytes[1..5].iter().all(|c| c.is_ascii_digit()) { return None; }
    match bytes.len() {
        5 => Some(t), // Txxxx
        9 if bytes[5] == b'.' && bytes[6..9].iter().all(|c| c.is_ascii_digit()) => Some(t), // Txxxx.yyy
        _ => None,
    }
}
/// DURCISSEMENT 3a — le SQL BRUT (is_soql=false) lit l'INTÉGRALITÉ de la base (tout `SELECT … FROM`),
/// donc une règle en SQL brut = lecture totale -> RÉSERVÉE à l'admin. Les règles GXQL (langage borné,
/// read-only, sur `event`) restent permises à l'editor, comme tous les parsers/playbooks. Pur (testable
/// sans AppState), utilisé par rule_create ET rule_update.
pub(crate) fn raw_sql_allowed(is_soql: bool, role: &str) -> bool {
    // #59 : plafond = base admin, ET la perm `raw_sql` non RETIRÉE par un rôle composable. Mode 0 (role de
    // base) -> effective_base_role(role)==role & role_perm_denied=false -> BYTE-IDENTIQUE à `role=="admin"`.
    is_soql || (effective_base_role(role) == "admin" && !role_perm_denied(role, "raw_sql"))
}
/// #1c — VALIDATION UNIFIÉE du contenu de détection À L'ENREGISTREMENT (garde-fous #1/#2/#3), fail-closed.
/// Pure (testable sans AppState), branchée sur create ET update des règles/parseurs/playbooks. Réutilise
/// STRICTEMENT le socle existant : `raw_sql_allowed` (SQL brut=admin), `rule_sql` (compile GXQL via
/// guatx_core::soql / substitue __FROM__ en SQL brut), `action_kind_valid` (ENUM FERMÉ dérivé d'action_valid).
/// `kind` ∈ "rule" | "playbook" | "parser". Renvoie Err((StatusCode, message clair)) -> l'appelant répond
/// directement (403 SQL brut non-admin / 400 requête ou regex qui ne compile pas / 400 action hors-enum).
pub(crate) fn validate_detection_content(
    kind: &str,
    is_soql: bool,
    query: &str,
    action_kind: &str,
    window_s: i64,
    role: &str,
) -> Result<(), (StatusCode, String)> {
    match kind {
        // Parseur : la config est une REGEX (le champ `query` porte le motif ici). Non vide, ≤1000, compile.
        "parser" => {
            if query.is_empty() || query.len() > 1000 {
                return Err((StatusCode::BAD_REQUEST, "motif vide ou trop long (≤1000 caractères)".into()));
            }
            if regex::Regex::new(query).is_err() {
                return Err((StatusCode::BAD_REQUEST, "regex invalide".into()));
            }
            Ok(())
        }
        // Règle / playbook : GXQL borné (editor OK) ou SQL brut (admin only), qui DOIT compiler.
        "rule" | "playbook" => {
            // garde-fou #2 : SQL brut (is_soql=false) = RÉSERVÉ ADMIN, enforce SERVEUR (create + update).
            if !raw_sql_allowed(is_soql, role) {
                return Err((StatusCode::FORBIDDEN, "SQL brut réservé à l'administrateur (utilisez GXQL)".into()));
            }
            // garde-fou #1 : la requête doit COMPILER (même chemin que l'éval/test/overlay -> zéro angle mort).
            if let Err(e) = rule_sql(query, is_soql, window_s) {
                return Err((StatusCode::BAD_REQUEST, format!("requête invalide : {e}")));
            }
            // garde-fou #3 : un playbook ne référence QUE l'ENUM FERMÉ d'actions (pas de surface d'exécution custom).
            if kind == "playbook" {
                if let Err(e) = action_kind_valid(action_kind) {
                    return Err((StatusCode::BAD_REQUEST, e));
                }
                // DURCISSEMENT : un playbook PORTE une action RÉPONSE (ban/unban/kill/stop —
                // l'ENUM est intégralement DESTRUCTIF). ARMER une réponse automatique = RÉSERVÉ ADMIN. Un editor
                // conserve tout le CRUD détection (règles/parseurs) mais NE POSE PAS d'action auto. Combiné au
                // marquage `created_by_role` (run_playbooks n'auto-approuve QUE l'admin), `/api/mode active` seul
                // ne suffit JAMAIS à exécuter une action posée par un editor.
                // #64 : autorité admin EFFECTIVE ET la perm `arm_response` NON RETIRÉE (soustractif, calqué sur
                // `raw_sql_allowed`). Mode 0 / rôle de base -> byte-identique à `role != "admin"` (builtin jamais
                // denied). Un rôle composable base=admin AVEC deny `arm_response` NE peut PAS armer une réponse
                // via playbook (le deny subsiste ici — surface NON couverte par route_denied_perm=/api/actions).
                if action_kind_destructive(action_kind) && !(effective_base_role(role) == "admin" && !role_perm_denied(role, "arm_response")) {
                    return Err((StatusCode::FORBIDDEN, "poser une action de réponse automatique (ban/unban/kill/stop) est réservé à l'administrateur".into()));
                }
            }
            Ok(())
        }
        _ => Err((StatusCode::BAD_REQUEST, format!("type de contenu inconnu : {kind}"))),
    }
}
// `P10.25-g` — LES `COMMIT` DU CONTENU DE DÉTECTION SONT JUGÉS. MESURÉ le 2026-09-24 sur la forme d'avant (`COMMIT`
// refusé par un autorisateur, relecture à froid, témoins `cjds_`) : chaque geste ci-dessous rendait son succès sur une
// transaction que la base n'avait pas prise, la laissait OUVERTE sur l'écrivain, ce processus lisait l'état pendant, et le
// parseur créé ou modifié était CHARGÉ dans le registre de l'ingestion depuis cette transaction (le motif modifié
// remplaçait l'ancien) — absent au redémarrage. Un refus rend désormais l'une de ces causes en 503, la transaction
// fermée, rien de rechargé.

/// `P10.25-g` — le `COMMIT` d'une suppression (ou désactivation d'un contenu natif) refusé.
pub(crate) const CAUSE_SUPPRESSION_DE_CONTENU_NON_VALIDEE: &str = "SUPPRESSION NON FAITE : la base n'a pas validé la \
     transaction (COMMIT refusé) et l'a annulée — le contenu est toujours là, dans l'état d'activation qu'il avait, \
     et aucune trace n'est écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou \
     verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_SUPPRESSION_DE_CONTENU_NON_VALIDEE_TRANSACTION_NON_OUVERTE: &str = "SUPPRESSION NON FAITE : \
     la base n'a pas pris la transaction de la suppression (BEGIN refusé : verrou tenu, ou transaction d'un autre \
     geste pendante sur l'écrivain) — RIEN n'est écrit : le contenu est toujours là, dans l'état d'activation qu'il \
     avait, et aucune trace n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

/// `P10.25-g` — le `COMMIT` d'une bascule d'activation refusé.
pub(crate) const CAUSE_ACTIVATION_DE_CONTENU_INCHANGEE: &str = "ACTIVATION INCHANGÉE : la base n'a pas validé la \
     transaction (COMMIT refusé) et l'a annulée — le contenu garde son état d'avant (ce que vous désactiviez agit \
     toujours, ce que vous activiez n'agit pas), aucune dérogation n'est retenue pour le prochain démarrage et \
     aucune trace n'est écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou \
     verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_ACTIVATION_DE_CONTENU_INCHANGEE_TRANSACTION_NON_OUVERTE: &str = "ACTIVATION INCHANGÉE : la \
     base n'a pas pris la transaction de la bascule (BEGIN refusé : verrou tenu, ou transaction d'un autre geste \
     pendante sur l'écrivain) — RIEN n'est écrit : le contenu garde son état d'avant (ce que vous désactiviez agit \
     toujours, ce que vous activiez n'agit pas), aucune dérogation n'est retenue pour le prochain démarrage et \
     aucune trace n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

/// `P10.25-g` — le `COMMIT` de la création d'une règle refusé.
pub(crate) const CAUSE_REGLE_NON_CREEE: &str = "RÈGLE NON CRÉÉE : la base n'a pas validé la transaction (COMMIT \
     refusé) et l'a annulée — aucune règle n'est écrite, aucune évaluation ne la tirera, et aucune trace n'est \
     écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_REGLE_NON_CREEE_TRANSACTION_NON_OUVERTE: &str = "RÈGLE NON CRÉÉE : la base n'a pas pris la \
     transaction de la création (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : aucune règle n'est écrite, aucune évaluation ne la tirera, et aucune trace \
     n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

/// `P10.25-g` — le `COMMIT` de la modification d'une règle refusé.
pub(crate) const CAUSE_REGLE_INCHANGEE: &str = "RÈGLE INCHANGÉE : la base n'a pas validé la transaction (COMMIT \
     refusé) et l'a annulée — la règle garde sa requête, son seuil et son activation d'avant, et aucune trace n'est \
     écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_REGLE_INCHANGEE_TRANSACTION_NON_OUVERTE: &str = "RÈGLE INCHANGÉE : la base n'a pas pris la \
     transaction de la modification (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : la règle garde sa requête, son seuil et son activation d'avant, et aucune \
     trace n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

/// `P10.25-g` — le `COMMIT` de la création d'un parseur refusé.
pub(crate) const CAUSE_PARSEUR_NON_CREE: &str = "PARSEUR NON CRÉÉ : la base n'a pas validé la transaction (COMMIT \
     refusé) et l'a annulée — aucun parseur n'est écrit ni chargé par l'ingestion, et aucune trace n'est écrite. \
     Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_PARSEUR_NON_CREE_TRANSACTION_NON_OUVERTE: &str = "PARSEUR NON CRÉÉ : la base n'a pas pris la \
     transaction de la création (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : aucun parseur n'est écrit ni chargé par l'ingestion, et aucune trace n'est \
     écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

/// `P10.25-g` — le `COMMIT` de la modification d'un parseur refusé.
pub(crate) const CAUSE_PARSEUR_INCHANGE: &str = "PARSEUR INCHANGÉ : la base n'a pas validé la transaction (COMMIT \
     refusé) et l'a annulée — l'ingestion applique toujours le parseur d'avant, et aucune trace n'est écrite. \
     Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_PARSEUR_INCHANGE_TRANSACTION_NON_OUVERTE: &str = "PARSEUR INCHANGÉ : la base n'a pas pris la \
     transaction de la modification (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : l'ingestion applique toujours le parseur d'avant, et aucune trace n'est \
     écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

// `P10.20-l` — LA LIGNE QUI ARME LE GARDE-FOU N'A PAS ÉTÉ LUE : CE N'EST PAS UNE ABSENCE. La bascule d'activation, la
// modification et la suppression d'une règle ou d'un parseur lisaient leur ligne (`managed`, `is_soql`, `query`,
// `window_s`, `name`) par `match … { Ok(x) => x, Err(_) => not_found(…) }` : une base qui refusait la lecture (ligne
// qui ne se convertit pas, table retirée, verrou) se servait « règle introuvable » / « parseur introuvable », et le
// garde-fou que cette ligne arme (anti-contournement editor -> SQL brut, contenu natif non supprimable) n'était jamais
// jugé. Décision par défaut (vague AE) : trois issues — lue, le geste suit ; absente, le 404 d'avant à l'identique ;
// lecture ratée, 503 nommé, RIEN n'est écrit, activé, désactivé ni supprimé, la cause du moteur au journal seul (jamais
// la requête, le motif ni le nom : l'identifiant interne seul). Ces phrases ne nomment aucune transaction : aucune
// n'a été ouverte, c'est la lecture qui manque.

/// `P10.20-l` — la ligne du contenu à (dés)activer n'a pas été lue : rien n'est basculé.
pub(crate) const CAUSE_ACTIVATION_DE_CONTENU_INCHANGEE_NON_LU: &str = "ACTIVATION INCHANGÉE : la base n'a pas rendu \
     ce contenu de détection — ce n'est PAS « introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : \
     s'il existe, il garde son état d'avant (ce que vous désactiviez agit toujours, ce que vous activiez n'agit pas), \
     aucune dérogation n'est retenue pour le prochain démarrage, et aucune trace n'est écrite. Réessayez ; si le refus \
     persiste, sa table est illisible.";
/// `P10.20-l` — la règle à modifier n'a pas été lue : ni le garde-fou ni le PATCH ne sont jugés, rien n'est écrit.
pub(crate) const CAUSE_REGLE_INCHANGEE_NON_LUE: &str = "RÈGLE INCHANGÉE : la base n'a pas rendu cette règle — ce \
     n'est PAS « règle introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : si elle existe, elle \
     garde sa requête, son seuil, son activation et son statut d'avant, et aucune trace n'est écrite. Réessayez ; si le \
     refus persiste, la table des règles est illisible.";
/// `P10.20-l` — la règle à supprimer n'a pas été lue : rien n'est supprimé ni désactivé.
pub(crate) const CAUSE_REGLE_NON_SUPPRIMEE_NON_LUE: &str = "RÈGLE NON SUPPRIMÉE : la base n'a pas rendu cette règle \
     — ce n'est PAS « règle introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : si elle existe, \
     elle est toujours là, dans l'état d'activation qu'elle avait, et aucune trace n'est écrite. Réessayez ; si le refus \
     persiste, la table des règles est illisible.";
/// AVEU `P10.20-l` (vague AK) — la règle à essayer (dry-run) n'a pas été lue : aucune requête exécutée.
pub(crate) const CAUSE_REGLE_NON_ESSAYEE_NON_LUE: &str = "ESSAI DE LA RÈGLE NON FAIT : la base n'a pas rendu cette \
     règle — ce n'est PAS « règle introuvable », c'est une lecture qui n'a pas eu lieu. Aucune requête n'est exécutée \
     et aucune valeur n'est rendue ; l'essai n'écrit jamais rien. Réessayez ; si le refus persiste, la table des \
     règles est illisible.";
/// `P10.20-l` — le parseur à modifier n'a pas été lu : ni le garde-fou ni le PATCH ne sont jugés, rien n'est écrit.
pub(crate) const CAUSE_PARSEUR_INCHANGE_NON_LU: &str = "PARSEUR INCHANGÉ : la base n'a pas rendu ce parseur — ce \
     n'est PAS « parseur introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : s'il existe, \
     l'ingestion applique toujours le parseur d'avant, et aucune trace n'est écrite. Réessayez ; si le refus persiste, \
     la table des parseurs est illisible.";
/// `P10.20-l` — le parseur à supprimer n'a pas été lu : rien n'est supprimé ni désactivé.
pub(crate) const CAUSE_PARSEUR_NON_SUPPRIME_NON_LU: &str = "PARSEUR NON SUPPRIMÉ : la base n'a pas rendu ce parseur \
     — ce n'est PAS « parseur introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : s'il existe, il \
     est toujours là, dans l'état d'activation qu'il avait, et aucune trace n'est écrite. Réessayez ; si le refus \
     persiste, la table des parseurs est illisible.";

/// #1c garde-fou #4/#6 — suppression MANAGED-AWARE + audit #1b, transactionnelle fail-closed. Politique :
/// - managed=2 (ad-hoc UI)      -> DELETE réel (destructif, audit sévérité 3) ;
/// - managed=0 (builtin/seed)   -> enabled=0 (DÉSACTIVÉ, jamais détruit ; durable car les seeds sont one-shot) ;
/// - managed=1 (overlay config.d) -> REFUS 409 (le fichier git le ré-imposerait au boot -> à retirer côté source).
/// Renvoie le corps JSON de succès ou (StatusCode, message) d'erreur. `table` ∈ rule|playbook|parser (nom
/// littéral -> interpolé dans le SQL : NE JAMAIS exposer à une entrée utilisateur, appelé avec des constantes).
pub(crate) fn delete_managed_row_tx(conn: &Connection, table: &str, audit_prefix: &str, id: i64, managed: i64, actor: &str) -> Result<Value, (StatusCode, String)> {
    if managed == 1 {
        return Err((StatusCode::CONFLICT, "contenu overlay (config.d) géré par fichier versionné — retirez-le côté git, pas via l'UI".into()));
    }
    if ouvrir_sa_transaction(conn, "detection", &format!("suppression de {table} #{id}")).is_err() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, CAUSE_SUPPRESSION_DE_CONTENU_NON_VALIDEE_TRANSACTION_NON_OUVERTE.to_string()));
    }
    let outcome: rusqlite::Result<Value> = (|| {
        if managed == 2 {
            conn.execute(&format!("DELETE FROM {table} WHERE id=?1"), params![id])?;
            audit_config_change(
                conn, &format!("{audit_prefix}.delete"),
                &format!("{table} #{id} supprimé par {actor}"), 3,
                &format!("{table} de détection #{id} supprimé par {actor}"),
                &json!({ "op": "delete", "table": table, "id": id, "actor": actor }).to_string(),
            )?;
            Ok(json!({ "ok": true, "deleted": true }))
        } else {
            conn.execute(&format!("UPDATE {table} SET enabled=0 WHERE id=?1"), params![id])?;
            audit_config_change(
                conn, &format!("{audit_prefix}.disable"),
                &format!("{table} builtin #{id} désactivé par {actor}"), 2,
                &format!("{table} builtin #{id} désactivé (non supprimé) par {actor}"),
                &json!({ "op": "disable", "table": table, "id": id, "builtin": true, "actor": actor }).to_string(),
            )?;
            Ok(json!({ "ok": true, "deleted": false, "disabled": true, "message": "contenu builtin : désactivé au lieu d'être supprimé" }))
        }
    })();
    match outcome {
        Ok(body) => match valider_la_transaction(conn) {
            Ok(()) => Ok(body),
            Err(refus) => {
                eprintln!("[detection] WARN suppression de {table} #{id} NON validée : {refus}");
                Err((StatusCode::SERVICE_UNAVAILABLE, CAUSE_SUPPRESSION_DE_CONTENU_NON_VALIDEE.to_string()))
            }
        },
        // `P10.29-l` — phrase fixe au client (l'appelant la sert par `err_json`, avec l'identifiant de corrélation),
        // cause du moteur au journal seul : geste, table et identifiant de ligne, jamais la requête ni le nom de la règle.
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            eprintln!("[detection] WARN suppression de {table} #{id} refusée : transaction d'audit annulée, aucune modification ({e})");
            Err((StatusCode::INTERNAL_SERVER_ERROR, PHRASE_ECHEC_TRANSACTION_AUDIT.to_string()))
        }
    }
}
/// P11.5-c — CE QU'UNE MODIFICATION D'OVERLAY NE DIT PAS D'ELLE-MÊME.
///
/// LE DÉFAUT MESURÉ (2026-08-23, routeur réel). Un administrateur modifie une règle `managed=1` (overlay
/// `config.d`) : le serveur répond `200 {"ok":true}`, la console affiche un succès… et au prochain
/// démarrage `load_overlay_rules` réécrit la ligne depuis le fichier versionné (`UPDATE rule SET query=…,
/// threshold=…, managed=1 …`). La modification disparaît sans qu'un mot n'ait été dit. C'est
/// le pire des deux mondes : ni un refus nommé (comme la SUPPRESSION, qui rend 409 avec sa raison), ni un
/// changement durable. Vu de l'exploitant, « l'administrateur ne peut pas éditer les règles ».
///
/// CE QUE CETTE FONCTION REND. La phrase à joindre à la réponse d'une modification acceptée, quand le
/// contenu est un overlay — et RIEN dans tous les autres cas (`managed=0` builtin adopté en ad-hoc,
/// `managed=2` ad-hoc : la modification est durable, il n'y a rien à dire). Pure, donc testable seule.
/// `objet` est un littéral serveur ACCORDÉ (`Cette règle` / `Ce parseur` / `Ce playbook`), jamais une
/// entrée utilisateur ; `kind` (`rule`/`parser`/`playbook`) sélectionne les champs épargnés à nommer.
///
/// P11.5-d — LA PHRASE A ÉTÉ RENDUE VRAIE PLUTÔT QUE PRUDENTE. Elle affirmait « Seule la bascule
/// actif/inactif survit » : c'était faux DEUX FOIS. La bascule posée depuis CE formulaire ne survivait
/// pas (elle n'écrivait aucune dérogation — corrigé par `persister_derogation_activation`), et trois
/// réglages de tir, eux, survivaient sans que rien ne le dise (`champs_epargnes_par_la_reimposition`,
/// dérivés du `SET` réel). Ce que la phrase promet est désormais ce que le code tient.
pub(crate) fn avertissement_overlay(objet: &str, kind: &str, managed: i64) -> Option<String> {
    if managed != 1 {
        return None;
    }
    let epargnes = champs_epargnes_par_la_reimposition(kind);
    let survivants = if epargnes.is_empty() {
        String::new()
    } else {
        format!(" Survivent aussi les réglages que le fichier ne porte pas : {}.", epargnes.join(", "))
    };
    Some(format!(
        "{objet} vient d'un overlay de configuration (config.d) : au prochain démarrage, le fichier \
         versionné réimpose les champs qu'il porte, et CES modifications-là seront perdues. \
         L'activation/désactivation, elle, SURVIT : elle est enregistrée à part (dérogation) et \
         rétablie après le fichier, que vous la posiez par l'interrupteur de la liste ou par la case de \
         ce formulaire.{survivants} Le nom, lui, ne peut pas être changé ici : c'est lui qui adosse la \
         ligne à son fichier. Pour un changement durable du reste, modifiez le fichier côté dépôt."
    ))
}

/// P11.5-d — LES CHAMPS QU'UNE ÉDITION D'OVERLAY CONSERVE MALGRÉ LE REDÉMARRAGE, **dérivés** et non
/// recopiés : tout ce que l'API sait écrire et que le `SET` de la réimposition n'écrase pas.
///
/// LE DÉFAUT MESURÉ (2026-08-23). L'avertissement généralisait — « le fichier réimpose son contenu » —
/// alors que l'`UPDATE` de réimposition épargne précisément trois réglages de bruit, dont une édition
/// SURVIT donc au redémarrage. Une phrase qui promet moins que ce que le code tient pousse l'exploitant
/// à rouvrir un fichier versionné pour un réglage qu'il pouvait poser depuis la console.
///
/// Un seul des deux ensembles est écrit à la main ici (`COLONNES_PATCHABLES_RULE`), et il est LU DEPUIS
/// LA SOURCE par une garde de test plutôt qu'énuméré une seconde fois ; l'autre côté
/// (`overlays::COLONNES_REIMPOSEES_RULE`) est le tableau qui CONSTRUIT le SQL, donc il ne peut pas
/// diverger de lui. `name` est retiré du résultat : le changer est refusé (409), il ne « survit » pas.
/// `enabled` EST réimposé par le fichier — mais la dérogation le rétablit ensuite, et la phrase le dit
/// à part plutôt que de le compter ici.
pub(crate) fn champs_epargnes_par_la_reimposition(kind: &str) -> Vec<&'static str> {
    match kind {
        "rule" => COLONNES_PATCHABLES_RULE
            .iter()
            .copied()
            .filter(|c| *c != "name" && !crate::overlays::COLONNES_REIMPOSEES_RULE.contains(c))
            .collect(),
        // Parseur et playbook : leur réimposition écrase TOUT ce que leur API sait écrire (hors le nom,
        // dont le changement est refusé) -> rien à annoncer comme survivant. Dérivé de la même façon par
        // la garde de test, qui échouerait si un champ neuf devenait patchable sans être réimposé.
        _ => Vec::new(),
    }
}

/// Les colonnes de `rule` que `rule_update` sait écrire. ÉCRITE UNE FOIS, et confrontée à la SOURCE de
/// `rule_update` par `avertissement_overlay_derive_les_champs_epargnes` : la garde relit les
/// `UPDATE rule SET <col>=?1 WHERE id=?2` du corps de la fonction, donc un champ patchable ajouté sans
/// être ajouté ici casse la garde au lieu de rendre la phrase fausse en silence.
pub(crate) const COLONNES_PATCHABLES_RULE: [&str; 14] = [
    "name", "query", "is_soql", "op", "threshold", "severity", "interval_s", "window_s", "enabled",
    "mitre", "compliance", "suppress_window_s", "throttle_field", "per_result",
];

/// P11.5-d — LE POINT UNIQUE d'écriture de la DÉROGATION D'ACTIVATION d'un contenu de détection.
///
/// LE DÉFAUT MESURÉ (2026-08-23). Deux gestes visuellement identiques avaient des durabilités OPPOSÉES :
/// l'interrupteur de la LIGNE (`set_content_enabled_tx`) écrivait `detection_override`, que
/// `apply_content_overrides` rétablit au démarrage ; la case « Activée » du FORMULAIRE d'édition,
/// postée à chaque enregistrement, ne faisait qu'un `UPDATE … SET enabled=…` que le fichier versionné
/// réimposait au boot suivant. Et c'est l'avertissement de CE formulaire qui affirmait « Seule la
/// bascule actif/inactif survit » — la seule chose dont il promettait la survie était justement celle
/// qui ne survivait pas.
///
/// Les deux gestes passent DÉSORMAIS par ici, dans la transaction de l'appelant (jamais la sienne : le
/// geste et sa dérogation sont commités ou annulés ensemble). Rend `true` quand une dérogation a été
/// écrite — c.-à-d. sur le contenu adossé à un fichier (`managed=1`) ; un `managed=0`/`2` porte son état
/// dans sa propre ligne et n'a rien à faire rétablir. `kind` est un LITTÉRAL serveur et `name` vient de
/// la BASE, jamais du client (injection-safe). Ne porte QUE `enabled`, jamais query/is_soql : aucune
/// élévation possible par cette surface.
pub(crate) fn persister_derogation_activation(
    conn: &Connection, kind: &str, name: &str, managed: i64, enabled: bool, actor: &str,
) -> rusqlite::Result<bool> {
    if managed != 1 {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO detection_override(kind,name,enabled,updated,updated_by) VALUES(?1,?2,?3,?4,?5) \
         ON CONFLICT(kind,name) DO UPDATE SET enabled=excluded.enabled, updated=excluded.updated, updated_by=excluded.updated_by",
        params![kind, name, enabled as i64, now(), actor],
    )?;
    Ok(true)
}

/// P11.5-d — LE REFUS de renommer un contenu de détection adossé à un fichier `config.d`.
///
/// LE DÉFAUT MESURÉ (2026-08-23, lecture du schéma réel). `rule.name` ne porte AUCUN `UNIQUE`
/// (db/schema.sql, et aucun index de `migrate.rs` n'en pose), et ce `name` est à la fois la clé par
/// laquelle le chargeur d'overlay retrouve sa ligne et celle sous laquelle `detection_override` retient
/// la dérogation d'activation. Renommer une ligne `managed=1` la détachait donc de son fichier : au
/// démarrage suivant le chargeur n'y retrouvait plus rien et INSÉRAIT une deuxième ligne, pendant que la
/// dérogation restait accrochée à un nom que plus personne ne porte.
///
/// Le chemin est FERMÉ, pas drapeauté — même patron que le refus de SUPPRIMER un overlay
/// (`delete_managed_row_tx`, 409 qui NOMME `config.d`) : validation HORS transaction, message qui nomme
/// CE QUI FAIT FOI et la sortie. Un PATCH qui renvoie le nom INCHANGÉ — ce que fait le formulaire à
/// chaque enregistrement — n'est pas un renommage et passe. `objet` est un littéral serveur.
/// NB : la contrainte `UNIQUE(name)` en base reste NON POSÉE — ce serait un franchissement de schéma et
/// une porte à sens unique ; ce refus applicatif ferme le chemin qui, seul, créait les doublons.
pub(crate) fn refuser_le_renommage_d_un_overlay(
    objet: &str, managed: i64, nom_actuel: &str, nom_demande: &str,
) -> Result<(), (StatusCode, String)> {
    if managed != 1 || nom_demande == nom_actuel {
        return Ok(());
    }
    Err((
        StatusCode::CONFLICT,
        format!(
            "« {nom_actuel} » vient d'un overlay de configuration (config.d) : son nom est la clé qui \
             adosse cette ligne à son fichier versionné, et celle sous laquelle sa dérogation \
             d'activation est retenue. Le changer ici ferait apparaître une deuxième ligne au prochain \
             démarrage et laisserait la dérogation sur un nom que plus rien ne porte. Renommez le \
             fichier côté dépôt, ou créez votre propre {objet} à partir de son contenu."
        ),
    ))
}

/// La réponse d'une modification de contenu de détection ACCEPTÉE : `{"ok":true}` comme avant, plus
/// `managed` et — pour un overlay — l'avertissement ci-dessus. Un client qui ignore les champs neufs voit
/// exactement ce qu'il voyait ; un client qui les lit peut enfin le DIRE.
pub(crate) fn reponse_modification_acceptee(objet: &str, kind: &str, managed: i64) -> Value {
    match avertissement_overlay(objet, kind, managed) {
        Some(a) => json!({ "ok": true, "managed": managed, "avertissement": a }),
        None => json!({ "ok": true, "managed": managed }),
    }
}

/// Enveloppe Response de `delete_managed_row_tx` (rule/playbook ; parser fait son propre reload).
pub(crate) fn delete_managed_row(conn: &Connection, table: &str, audit_prefix: &str, id: i64, managed: i64, actor: &str) -> Response {
    match delete_managed_row_tx(conn, table, audit_prefix, id, managed, actor) {
        Ok(body) => Json(body).into_response(),
        Err((code, msg)) => err_json(code, msg),
    }
}
/// #1c-toggle — CŒUR testable (sans AppState) de la bascule d'ACTIVATION d'un contenu de détection. `kind`/
/// `table` ∈ {rule|parser|playbook} sont des LITTÉRAUX serveur (jamais une entrée utilisateur -> le nom de
/// table interpolé est sûr). Politique MANAGED-AWARE, pendant symétrique de `delete_managed_row_tx` :
///  - managed=1 (overlay config.d) : UPSERT `detection_override(kind,name,enabled)` PUIS flippe la ligne live.
///    L'override est réappliqué au boot (apply_content_overrides) -> le choix SURVIT au reboot (fix du 409 :
///    on n'a plus besoin d'éditer le fichier git + redéployer pour (dés)activer un overlay depuis l'UI) ;
///  - managed=0/2 (builtin/seed | ad-hoc UI) : flippe simplement `enabled` (l'état persiste dans la ligne —
///    les seeds sont one-shot, l'ad-hoc n'est jamais re-seedé) ; AUCUN override écrit (comportement historique).
/// Transaction fail-closed + AUDIT non-purgeable (audit_config_change : ledger tamper-evident + event
/// `plume-config` alertable -> la règle de self-détection #59 voit toute (dés)activation de détection). Un
/// override ne porte QUE `enabled`, JAMAIS query/is_soql -> impossible d'activer une règle SQL brut d'autrui
/// ou d'élever quoi que ce soit via cette surface. Le nom vient de la BASE (pas du client) -> injection-safe.
pub(crate) fn set_content_enabled_tx(conn: &Connection, kind: &str, table: &str, id: i64, enabled: bool, actor: &str) -> Result<Value, (StatusCode, String)> {
    // `P10.20-l` — trois issues : lue, la bascule suit ; absente, le 404 d'avant ; lecture ratée, 503
    // `CAUSE_ACTIVATION_DE_CONTENU_INCHANGEE_NON_LU`, rien n'est basculé ni dérogé, la cause du moteur au journal seul.
    let lue = conn
        .query_row(&format!("SELECT name,managed FROM {table} WHERE id=?1"), params![id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .optional();
    let (name, managed): (String, i64) = match lue {
        Ok(Some(x)) => x,
        Ok(None) => return Err((StatusCode::NOT_FOUND, format!("{kind} introuvable"))),
        Err(e) => {
            eprintln!("[detection] WARN {kind} #{id} NON lu pour la bascule d'activation, rien n'est basculé : {e}");
            return Err((StatusCode::SERVICE_UNAVAILABLE, CAUSE_ACTIVATION_DE_CONTENU_INCHANGEE_NON_LU.to_string()));
        }
    };
    if ouvrir_sa_transaction(conn, "detection", &format!("bascule d'activation de {kind} #{id}")).is_err() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, CAUSE_ACTIVATION_DE_CONTENU_INCHANGEE_TRANSACTION_NON_OUVERTE.to_string()));
    }
    let en = enabled as i64;
    let (word, verb) = if enabled { ("enable", "activé") } else { ("disable", "désactivé") };
    let outcome: rusqlite::Result<()> = (|| {
        conn.execute(&format!("UPDATE {table} SET enabled=?1 WHERE id=?2"), params![en, id])?;
        // managed=1 : PERSISTE la décision (keyé par name, stable across boots) -> gagne au prochain boot.
        // P11.5-d : par le POINT UNIQUE, celui que la case « Activée » du formulaire d'édition emprunte
        // aussi désormais — deux gestes identiques à l'écran ne peuvent plus avoir deux durabilités.
        persister_derogation_activation(conn, kind, &name, managed, enabled, actor)?;
        audit_config_change(
            conn,
            &format!("config.{kind}.{word}"),
            &format!("{kind} '{name}' (#{id}) {verb} par {actor}"),
            2,
            &format!("{kind} de détection '{name}' {verb} par {actor}"),
            &json!({ "op": "set_enabled", "kind": kind, "id": id, "name": name, "enabled": enabled, "managed": managed, "override": managed == 1, "actor": actor }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        Ok(()) => match valider_la_transaction(conn) {
            Ok(()) => Ok(json!({ "ok": true, "enabled": enabled, "managed": managed, "override": managed == 1 })),
            Err(refus) => {
                eprintln!("[detection] WARN bascule d'activation de {kind} #{id} NON validée : {refus}");
                Err((StatusCode::SERVICE_UNAVAILABLE, CAUSE_ACTIVATION_DE_CONTENU_INCHANGEE.to_string()))
            }
        },
        // `P10.29-l` — phrase fixe au client (l'appelant la sert par `err_json`, avec l'identifiant de corrélation),
        // cause du moteur au journal seul : geste, genre et identifiant de ligne, jamais la requête ni le nom du contenu.
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            eprintln!("[detection] WARN bascule d'activation de {kind} #{id} refusée : transaction d'audit annulée, aucune modification ({e})");
            Err((StatusCode::INTERNAL_SERVER_ERROR, PHRASE_ECHEC_TRANSACTION_AUDIT.to_string()))
        }
    }
}
/// Extrait le booléen `enabled` OBLIGATOIRE du corps ({enabled:bool}). Absent/non-booléen -> 400 explicite.
fn body_enabled(b: &Value) -> Result<bool, Response> {
    b.get("enabled").and_then(|v| v.as_bool()).ok_or_else(|| bad_req("champ 'enabled' (booléen) requis"))
}
/// POST /api/rules/{id}/enabled {enabled:bool} — bascule d'activation d'une RÈGLE, ADMIN-only (gate route
/// `route_min_role` + re-check `require_admin` = default-deny en profondeur) + audité. FONCTIONNE pour TOUS les
/// managed, y compris les overlays config.d (managed=1) via un override persistant qui survit au reboot.
pub(crate) async fn rule_set_enabled(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>, Json(b): Json<Value>) -> Response {
    if let Err(r) = require_admin(&au) { return r; }
    let enabled = match body_enabled(&b) { Ok(e) => e, Err(r) => return r };
    crate::req_conn!(st, au, conn);
    match set_content_enabled_tx(&conn, "rule", "rule", id, enabled, &au.name) {
        Ok(body) => Json(body).into_response(),
        Err((code, msg)) => err_json(code, msg),
    }
}
/// POST /api/parsers/{id}/enabled — bascule d'activation d'un PARSEUR (ADMIN-only + audité). Recharge le
/// registre compilé après coup (parsers_reload) -> l'ingest reflète l'état immédiatement, comme parser_update.
pub(crate) async fn parser_set_enabled(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>, Json(b): Json<Value>) -> Response {
    if let Err(r) = require_admin(&au) { return r; }
    let enabled = match body_enabled(&b) { Ok(e) => e, Err(r) => return r };
    crate::req_conn!(st, au, conn);
    match set_content_enabled_tx(&conn, "parser", "parser", id, enabled, &au.name) {
        Ok(body) => { parsers_reload(&conn, req_db_path(&st, &au).as_str()); Json(body).into_response() }
        Err((code, msg)) => err_json(code, msg),
    }
}
/// POST /api/playbooks/{id}/enabled — bascule d'activation d'un PLAYBOOK (ADMIN-only + audité). NB : (dés)activer
/// un playbook ne change QUE `enabled` — l'ARMEMENT réel d'une réponse destructive reste gouverné par le mode
/// global + created_by_role (run_playbooks n'auto-approuve que l'admin) : ce toggle ne contourne pas ce garde.
pub(crate) async fn playbook_set_enabled(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>, Json(b): Json<Value>) -> Response {
    if let Err(r) = require_admin(&au) { return r; }
    let enabled = match body_enabled(&b) { Ok(e) => e, Err(r) => return r };
    crate::req_conn!(st, au, conn);
    // `P10.21-e` — ARMER une ligne sous le plancher de fenêtre est refusé (400 nommé, rien d'écrit) ; la
    // couper reste admis. Ligne introuvable : `set_content_enabled_tx` rend son 404.
    if enabled {
        match conn.query_row("SELECT window_s, interval_s FROM playbook WHERE id=?1", params![id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))) {
            Ok((window_s, interval_s)) => {
                if let Err(cause) = crate::handlers::playbooks::juger_le_plancher_de_fenetre_du_playbook(window_s, interval_s) {
                    return err_json(StatusCode::BAD_REQUEST, cause);
                }
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => {}
            // La fenêtre n'a pas pu être lue : l'armement n'est pas jugé, il n'est donc pas fait. `P10.29-l` — la phrase
            // garde son statut 500 et perd le texte du moteur, qui va au journal seul avec l'identifiant de corrélation.
            Err(e) => {
                let (corr, r) = crate::err_json_et_identifiant(StatusCode::INTERNAL_SERVER_ERROR, format!("playbook #{id} non activé : sa fenêtre n'a pas pu être lue pour juger le plancher — rien n'est écrit"));
                eprintln!("[{}] [detection] WARN playbook #{id} non activé : sa fenêtre n'a pas pu être lue pour juger le plancher, rien n'est écrit ({e})", corr.unwrap_or_default());
                return r;
            }
        }
    }
    match set_content_enabled_tx(&conn, "playbook", "playbook", id, enabled, &au.name) {
        Ok(body) => Json(body).into_response(),
        Err((code, msg)) => err_json(code, msg),
    }
}
/// #48 — valide/normalise les champs de tir avancé (suppress_window_s / throttle_field / per_result).
/// `throttle_field` est borné à [a-zA-Z0-9_.] (nom de champ ; jamais concaténé à du SQL). Longueur <=64.
pub(crate) fn adv_fire_fields(b: &Value) -> Result<(i64, String, i64), String> {
    let suppress_window_s = b.i64_field("suppress_window_s", 0).max(0);
    let throttle_field = b.str_field("throttle_field").trim().to_string();
    if !throttle_field.is_empty() && (throttle_field.len() > 64 || !throttle_field.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))) {
        return Err("throttle_field : nom de champ [a-zA-Z0-9_.] (max 64) attendu".into());
    }
    let per_result = b.bool_field("per_result", false) as i64;
    Ok((suppress_window_s, throttle_field, per_result))
}

pub(crate) async fn rule_create(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    let is_soql = b.bool_field("is_soql", true);
    let query = b.str_field("query").to_string();
    let window_s = b.i64_field("window_s", 3600);
    // #1c garde-fous #1/#2 : SQL brut=admin + la requête DOIT compiler (GXQL via core) — AVANT toute écriture.
    if let Err((code, msg)) = validate_detection_content("rule", is_soql, &query, "", window_s, &au.role) {
        return err_json(code, msg);
    }
    // normalise/valide le tag MITRE côté serveur (défense en profondeur). Invalide -> erreur explicite.
    let mitre = match norm_mitre(b.str_field("mitre")) {
        Some(m) => m,
        None => return bad_req("MITRE invalide : format attendu Txxxx ou Txxxx.yyy"),
    };
    // #38 : tags de conformité (cadre[:contrôle], CSV) — normalisés/validés serveur (cadre ∈ vocab, contrôle
    // charset-borné). Vide autorisé (règle non taguée -> mode 0). Cadre inconnu / contrôle invalide -> 400.
    let compliance = match norm_compliance(b.str_field("compliance")) {
        Some(c) => c,
        None => return bad_req("conformité invalide : attendu `cadre[:contrôle]` (cadre ∈ vocab, ex pci_dss:8.7,hipaa:164.312)"),
    };
    let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("Règle").to_string();
    let enabled = b.bool_field("enabled", true) as i64;
    let op = b.get("op").and_then(|v| v.as_str()).unwrap_or(">").to_string();
    let threshold = b.get("threshold").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let severity = b.i64_field("severity", 2);
    let interval_s = b.i64_field("interval_s", 300);
    // #48 SUPPRESSION AVANCÉE (optionnelle ; défauts 0/''/false = comportement historique) :
    //  - suppress_window_s : mute le re-tir N s après un tir (fenêtre de suppression) ;
    //  - throttle_field : dédup par valeur d'un CHAMP (ex src_ip) — identifiant borné [a-zA-Z0-9_.] (lecture
    //    par nom en Rust, jamais concaténé à du SQL) ;
    //  - per_result : une alerte par résultat matché (au lieu d'une par règle).
    let (suppress_window_s, throttle_field, per_result) = match adv_fire_fields(&b) {
        Ok(x) => x,
        Err(m) => return bad_req(m),
    };
    crate::req_conn!(st, au, conn);
    // #1c garde-fou #6 : transaction fail-closed (patron retention_settings_put) — INSERT managed=2 + audit
    // #1b (ledger + event plume-config) ; si l'audit échoue -> ROLLBACK (mutation JAMAIS persistée sans trace).
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "detection", &format!("création de la règle '{name}'"), CAUSE_REGLE_NON_CREEE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<i64> = (|| {
        conn.execute(
            "INSERT INTO rule(name,enabled,query,is_soql,op,threshold,severity,interval_s,window_s,mitre,compliance,suppress_window_s,throttle_field,per_result,managed) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,2)",
            params![name, enabled, query, is_soql as i64, op, threshold, severity, interval_s, window_s, mitre, compliance, suppress_window_s, throttle_field, per_result],
        )?;
        let id = conn.last_insert_rowid();
        audit_config_change(
            &conn,
            "config.rule.create",
            &format!("règle '{name}' (#{id}) créée par {}", au.name),
            2,
            &format!("règle de détection '{name}' créée par {}", au.name),
            &json!({ "op": "create", "kind": "rule", "id": id, "name": name, "is_soql": is_soql, "actor": au.name }).to_string(),
        )?;
        Ok(id)
    })();
    match outcome {
        Ok(id) => rendre_apres_validation(&conn, "detection", &format!("création de la règle '{name}'"), CAUSE_REGLE_NON_CREEE, || {
            Json(json!({ "id": id, "managed": 2 })).into_response()
        }),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            // `P10.29-l` — phrase fixe au client (statut 500 inchangé), cause du moteur au journal seul.
            servir_l_echec_de_la_transaction_d_audit("[detection]", "création d'une règle de détection", &e)
        }
    }
}
pub(crate) async fn rule_update(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>, Json(b): Json<Value>) -> Response {
    crate::req_conn!(st, au, conn);
    // État courant (is_soql/query/window/managed) pour calculer l'EFFECTIF post-PATCH et valider.
    // `P10.20-l` — trois issues : lue, le geste suit ; absente, le 404 d'avant ; lecture ratée, 503
    // `CAUSE_REGLE_INCHANGEE_NON_LUE` AVANT tout jugement : le garde-fou anti-contournement (SQL brut, contenu managé)
    // reste FERMÉ, rien n'est écrit, la cause du moteur au journal seul (jamais la requête).
    let cur = conn.query_row(
        "SELECT is_soql,query,window_s,managed,name FROM rule WHERE id=?1",
        params![id],
        |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, String>(4)?)),
    ).optional();
    let (cur_soql, cur_query, cur_window, cur_managed, cur_name) = match cur {
        Ok(Some(x)) => x,
        Ok(None) => return not_found("règle introuvable"),
        Err(e) => {
            eprintln!("[detection] WARN règle #{id} NON lue pour la modification, rien n'est écrit : {e}");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_REGLE_INCHANGEE_NON_LUE);
        }
    };
    // #1c garde-fous #1/#2 : is_soql/query/window EFFECTIFS après le PATCH (corps si fourni, sinon base).
    // Anti-contournement : un editor ne peut ni basculer en SQL brut ni éditer une règle SQL brut ; la
    // requête effective (GXQL ou SQL brut) DOIT compiler.
    let eff_soql = b.get("is_soql").and_then(|x| x.as_bool()).unwrap_or(cur_soql);
    let eff_query = b.get("query").and_then(|x| x.as_str()).map(|s| s.to_string()).unwrap_or(cur_query);
    let eff_window = b.get("window_s").and_then(|x| x.as_i64()).unwrap_or(cur_window);
    if let Err((code, msg)) = validate_detection_content("rule", eff_soql, &eff_query, "", eff_window, &au.role) {
        return err_json(code, msg);
    }
    // FIX HIGH-1b (bypass adopt-then-toggle en 2 requêtes) : modifier une détection BASELINE (seed/builtin
    // managed=0) est RÉSERVÉ ADMIN. Racine du contournement : l'effet de bord d'adoption managed=0->2 ci-dessous
    // rend `managed` EDITOR-inscriptible sur TOUTE édition d'un seed (même un PATCH vide), puis la garde HIGH-1
    // laissait passer une désactivation via son disjoint `cur_managed==2`. En interdisant TOUTE édition non-admin
    // d'un managed=0, plus aucune adoption pour un non-admin -> `managed` ne bascule JAMAIS 0->2 pour lui -> le
    // disjoint cur_managed==2 n'est atteignable que sur du contenu ad-hoc VRAIMENT créé par l'editor (POST
    // /api/rules insère managed=2 directement). Ferme AUSSI le trou "neuter-via-query" (un editor ne peut plus
    // éditer la requête d'un seed pour qu'elle ne matche jamais). Frontière : seed(0)+overlay(1)=admin-managés ;
    // l'editor a le CRUD COMPLET sur SON PROPRE ad-hoc (managed=2). La garde HIGH-1 reste en défense-en-profondeur.
    // INVARIANT : `cur_managed != 2` (et non `== 0`) — les OVERLAYS (managed=1) sont AUSSI admin-managés.
    // Avant : seul le seed(0) était protégé ; un editor pouvait transitoirement NEUTRALISER un overlay en éditant sa
    // query/threshold (tout SAUF `enabled`, déjà gardé). Frontière effective désormais : seed(0)+overlay(1)=admin-managés ;
    // SEUL l'ad-hoc managed=2 (créé par l'editor via POST) reste editor-éditable.
    if cur_managed != 2 && !au.is_admin() {
        return err_json(StatusCode::FORBIDDEN, "modifier une détection managée (seed/builtin/overlay) est réservé à l'administrateur ; créez plutôt votre propre règle");
    }
    // FIX HIGH-1 : basculer `enabled` sur une détection MANAGÉE (managed=0 seed / managed=1 overlay) = RÉSERVÉ
    // ADMIN — sinon un editor désactive une règle de sécu seedée (SEC4) ou fait taire un overlay. Un non-admin
    // ne peut toggler `enabled` QUE sur son propre contenu ad-hoc managed=2. Évalué sur le managed COURANT (avant
    // toute adoption managed=0->2 ci-dessous). Fail-closed : on REFUSE tout le PATCH (pas d'application partielle).
    // Style calqué sur les soft-gates de validate_detection_content (raw_sql_allowed / arm_response).
    let enabled_change = b.get("enabled").and_then(|x| x.as_bool());
    if enabled_change.is_some() && !(au.is_admin() || cur_managed == 2) {
        return err_json(StatusCode::FORBIDDEN, "activer/désactiver une détection managée (seed/overlay) est réservé à l'administrateur");
    }
    // P11.5-d : renommer une règle adossée à un fichier config.d est REFUSÉ (409), HORS transaction —
    // aucune écriture partielle. Un enregistrement de formulaire qui renvoie le nom inchangé passe.
    if let Some(n) = b.get("name").and_then(|x| x.as_str()) {
        if let Err((code, msg)) = refuser_le_renommage_d_un_overlay("règle", cur_managed, &cur_name, n) { return err_json(code, msg); }
    }
    // #1c garde-fou #6 : transaction fail-closed (patron retention_settings_put) + audit #1b.
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "detection", &format!("modification de la règle #{id}"), CAUSE_REGLE_INCHANGEE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<()> = (|| {
        // `P11.25-g` — la requête de preuves d'une règle liste CE QUE SA REQUÊTE COMPTE : elle ne vaut que pour cette
        // requête et cette nature. Une modification qui change l'une ou l'autre la RETIRE (NULL, plus aucune preuve
        // écrite) plutôt que de laisser servir des lignes que la règle ne compte plus ; une requête renvoyée à l'identique
        // la garde. Le seuil, l'opérateur et la fenêtre ne la retirent pas : ils ne changent pas la population, et la
        // fenêtre est lue sur la règle à chaque lecture des preuves. Le prédicat est celui des réimpositions d'overlay
        // (`preuves_d_alerte`), joué AVANT les écritures de `query` et `is_soql` : il compare la ligne d'avant au corps.
        conn.execute(
            &format!("UPDATE rule SET {} WHERE id=?3", crate::preuves_d_alerte::sql_preuves_gardees_si_requete_et_nature_inchangees("?1", "?2")),
            params![eff_soql as i64, eff_query, id],
        )?;
        if let Some(v) = b.get("name").and_then(|x| x.as_str()) { conn.execute("UPDATE rule SET name=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("query").and_then(|x| x.as_str()) { conn.execute("UPDATE rule SET query=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("is_soql").and_then(|x| x.as_bool()) { conn.execute("UPDATE rule SET is_soql=?1 WHERE id=?2", params![v as i64, id])?; }
        if let Some(v) = b.get("op").and_then(|x| x.as_str()) { conn.execute("UPDATE rule SET op=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("threshold").and_then(|x| x.as_f64()) { conn.execute("UPDATE rule SET threshold=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("severity").and_then(|x| x.as_i64()) { conn.execute("UPDATE rule SET severity=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("interval_s").and_then(|x| x.as_i64()) { conn.execute("UPDATE rule SET interval_s=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("window_s").and_then(|x| x.as_i64()) { conn.execute("UPDATE rule SET window_s=?1 WHERE id=?2", params![v, id])?; }
        // P11.5-d : la case « Activée » du formulaire emprunte le MÊME point unique que l'interrupteur de
        // la ligne -> sur un overlay (managed=1) la dérogation est écrite DANS CETTE TRANSACTION, et
        // `apply_content_overrides` la rétablit au démarrage suivant. `cur_name` est le nom d'AVANT le
        // PATCH : renommer un managed=1 est refusé plus haut, donc pour le seul cas où une dérogation
        // s'écrit, le nom courant EST le nom final.
        if let Some(v) = b.get("enabled").and_then(|x| x.as_bool()) {
            conn.execute("UPDATE rule SET enabled=?1 WHERE id=?2", params![v as i64, id])?;
            persister_derogation_activation(&conn, "rule", &cur_name, cur_managed, v, &au.name)?;
        }
        // MITRE normalisé (trim+upper, Txxxx[.yyy]) — invalide -> ignoré (additif, le front bloque en amont).
        if let Some(v) = b.get("mitre").and_then(|x| x.as_str()) {
            if let Some(m) = norm_mitre(v) { conn.execute("UPDATE rule SET mitre=?1 WHERE id=?2", params![m, id])?; }
        }
        // #38 : tags de conformité normalisés/validés — invalide -> ignoré (additif, comme mitre ; le front bloque).
        if let Some(v) = b.get("compliance").and_then(|x| x.as_str()) {
            if let Some(c) = norm_compliance(v) { conn.execute("UPDATE rule SET compliance=?1 WHERE id=?2", params![c, id])?; }
        }
        // #48 : champs de tir avancé (fenêtre de suppression / throttle-by-field / per-result). Patch optionnel.
        if let Some(v) = b.get("suppress_window_s").and_then(|x| x.as_i64()) { conn.execute("UPDATE rule SET suppress_window_s=?1 WHERE id=?2", params![v.max(0), id])?; }
        if let Some(v) = b.get("throttle_field").and_then(|x| x.as_str()) {
            let tf = v.trim();
            if tf.is_empty() || (tf.len() <= 64 && tf.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))) {
                conn.execute("UPDATE rule SET throttle_field=?1 WHERE id=?2", params![tf, id])?;
            }
        }
        if let Some(v) = b.get("per_result").and_then(|x| x.as_bool()) { conn.execute("UPDATE rule SET per_result=?1 WHERE id=?2", params![v as i64, id])?; }
        // #1c garde-fou #4 : éditer un builtin (managed=0) l'ADOPTE en contenu ad-hoc opérateur (managed=2)
        // -> il ne sera plus ré-écrasé par un re-seed. Un overlay (managed=1) garde managed=1 (le fichier
        // config.d GAGNE au prochain boot) ; un ad-hoc (managed=2) reste 2.
        if cur_managed == 0 { conn.execute("UPDATE rule SET managed=2 WHERE id=?1", params![id])?; }
        audit_config_change(
            &conn,
            "config.rule.update",
            &format!("règle #{id} modifiée par {}", au.name),
            2,
            &format!("règle de détection #{id} modifiée par {}", au.name),
            &json!({ "op": "update", "kind": "rule", "id": id, "is_soql": eff_soql, "enabled": enabled_change, "actor": au.name }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        Ok(()) => rendre_apres_validation(&conn, "detection", &format!("modification de la règle #{id}"), CAUSE_REGLE_INCHANGEE, || {
            Json(reponse_modification_acceptee("Cette règle", "rule", cur_managed)).into_response()
        }),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            // `P10.29-l` — phrase fixe au client (statut 500 inchangé), cause du moteur au journal seul.
            servir_l_echec_de_la_transaction_d_audit("[detection]", &format!("modification de la règle #{id}"), &e)
        }
    }
}
/// #1c garde-fou #4 : la suppression DESTRUCTIVE est réservée au contenu ad-hoc UI (managed=2). Un builtin
/// (managed=0) est DÉSACTIVÉ (enabled=0), jamais supprimé (durable : les seeds sont one-shot). Un overlay
/// (managed=1) est refusé (409) : le fichier config.d le ré-imposerait au boot -> à retirer côté git.
pub(crate) async fn rule_delete(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    crate::req_conn!(st, au, conn);
    // `P10.20-l` — trois issues : lue, le retrait suit ; absente, le 404 d'avant ; lecture ratée, 503
    // `CAUSE_REGLE_NON_SUPPRIMEE_NON_LUE`, rien n'est supprimé ni désactivé, la cause du moteur au journal seul.
    let lue = conn.query_row("SELECT managed FROM rule WHERE id=?1", params![id], |r| r.get::<_, i64>(0)).optional();
    let managed = match lue {
        Ok(Some(m)) => m,
        Ok(None) => return not_found("règle introuvable"),
        Err(e) => {
            eprintln!("[detection] WARN règle #{id} NON lue pour la suppression, rien n'est supprimé : {e}");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_REGLE_NON_SUPPRIMEE_NON_LUE);
        }
    };
    delete_managed_row(&conn, "rule", "config.rule", id, managed, &au.name)
}
// ---- Parsers (registre modulaire) : CRUD + test. Toute écriture -> parsers_reload (cache compilé). ----
pub(crate) async fn parsers_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    crate::req_conn!(st, au, conn);
    // `P10.7-f` (rang 2) — LE REGISTRE DES ANALYSEURS EST ENTIER OU AVOUÉ. Avant : liste vide sur préparation
    // ratée, et `.map(|x| x.flatten().collect()).unwrap_or_default()` pour la ligne illisible. Cette vue est
    // celle où l'on VÉRIFIE qu'un format est couvert : un analyseur avalé s'y lit « ce format n'est pas
    // analysé », alors qu'il l'est — ou, pire, on en réécrit un second qui entrera en conflit. Soldé en bloc,
    // aveu sous la forme du dépôt (`corps_de_liste_illisible`).
    let lues: rusqlite::Result<Vec<Value>> = conn
        .prepare("SELECT id,name,source,pattern,enabled,builtin,managed FROM parser ORDER BY builtin DESC, source, id")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok(json!({
                "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "source": r.get::<_, String>(2)?,
                "pattern": r.get::<_, String>(3)?, "enabled": r.get::<_, i64>(4)? != 0, "builtin": r.get::<_, i64>(5)? != 0,
                "managed": r.get::<_, i64>(6)?
            })))?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
    match lues {
        Ok(rows) => Json(json!({ "parsers": rows })),
        Err(_) => Json(crate::handlers::liste_bornee::corps_de_liste_illisible(json!({}), "parsers")),
    }
}
pub(crate) async fn parser_create(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    let pat = b.str_field("pattern").to_string();
    // #1c garde-fou #1 : la regex doit être non vide, ≤1000, compiler — AVANT toute écriture.
    if let Err((code, msg)) = validate_detection_content("parser", true, &pat, "", 0, &au.role) {
        return err_json(code, msg);
    }
    let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("Parser").to_string();
    let source = b.get("source").and_then(|v| v.as_str()).unwrap_or("*").to_string();
    let enabled = b.bool_field("enabled", true) as i64;
    crate::req_conn!(st, au, conn);
    // #1c garde-fous #4/#6 : INSERT builtin=0 managed=2 (ad-hoc UI) + audit #1b, transaction fail-closed.
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "detection", &format!("création du parseur '{name}'"), CAUSE_PARSEUR_NON_CREE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<i64> = (|| {
        conn.execute(
            "INSERT INTO parser(name,source,pattern,enabled,builtin,managed,created) VALUES(?1,?2,?3,?4,0,2,?5)",
            params![name, source, pat, enabled, now()],
        )?;
        let id = conn.last_insert_rowid();
        audit_config_change(
            &conn, "config.parser.create",
            &format!("parseur '{name}' (#{id}) créé par {}", au.name), 2,
            &format!("parseur '{name}' créé par {}", au.name),
            &json!({ "op": "create", "kind": "parser", "id": id, "name": name, "source": source, "actor": au.name }).to_string(),
        )?;
        Ok(id)
    })();
    match outcome {
        Ok(id) => rendre_apres_validation(&conn, "detection", &format!("création du parseur '{name}'"), CAUSE_PARSEUR_NON_CREE, || {
            parsers_reload(&conn, req_db_path(&st, &au).as_str());
            Json(json!({ "id": id, "managed": 2 })).into_response()
        }),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            // `P10.29-l` — phrase fixe au client (statut 500 inchangé), cause du moteur au journal seul.
            servir_l_echec_de_la_transaction_d_audit("[detection]", "création d'un parseur", &e)
        }
    }
}
pub(crate) async fn parser_update(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>, Json(b): Json<Value>) -> Response {
    crate::req_conn!(st, au, conn);
    // `P10.20-l` — trois issues : lu, le geste suit ; absent, le 404 d'avant ; lecture ratée, 503
    // `CAUSE_PARSEUR_INCHANGE_NON_LU` AVANT tout jugement (contenu managé), rien n'est écrit ni rechargé, la cause du
    // moteur au journal seul (jamais le motif).
    let cur = conn.query_row(
        "SELECT managed,name FROM parser WHERE id=?1",
        params![id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
    ).optional();
    let (cur_managed, cur_name) = match cur {
        Ok(Some(x)) => x,
        Ok(None) => return not_found("parseur introuvable"),
        Err(e) => {
            eprintln!("[detection] WARN parseur #{id} NON lu pour la modification, rien n'est écrit : {e}");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_PARSEUR_INCHANGE_NON_LU);
        }
    };
    // #1c garde-fou #1 : si un motif est fourni, il DOIT compiler (≤1000) -> sinon 400 (avant écriture).
    if let Some(v) = b.get("pattern").and_then(|x| x.as_str()) {
        if let Err((code, msg)) = validate_detection_content("parser", true, v, "", 0, &au.role) {
            return err_json(code, msg);
        }
    }
    // FIX HIGH-1b (bypass adopt-then-toggle) : modifier un parseur BASELINE (seed/builtin managed=0) = ADMIN
    // seul — sinon l'adoption managed=0->2 (plus bas) sert de tremplin à une désactivation editor + ferme le
    // neuter-via-pattern. Frontière : baseline(0)+overlay(1)=admin ; editor CRUD complet sur SON ad-hoc (managed=2).
    // INVARIANT : `cur_managed != 2` — overlay(1) admin-managé au même titre que le seed(0).
    if cur_managed != 2 && !au.is_admin() {
        return err_json(StatusCode::FORBIDDEN, "modifier un parseur managé (seed/builtin/overlay) est réservé à l'administrateur ; créez plutôt votre propre parseur");
    }
    // FIX HIGH-1 : toggler `enabled` sur un parseur managé (managed=0 seed/builtin, managed=1 overlay) = ADMIN
    // seul ; un non-admin ne bascule `enabled` que sur son parseur ad-hoc managed=2. Fail-closed (refuse tout le
    // PATCH). Évalué sur le managed COURANT (avant l'adoption managed=0->2 plus bas).
    let enabled_change = b.get("enabled").and_then(|x| x.as_bool());
    if enabled_change.is_some() && !(au.is_admin() || cur_managed == 2) {
        return err_json(StatusCode::FORBIDDEN, "activer/désactiver une détection managée (seed/overlay) est réservé à l'administrateur");
    }
    // P11.5-d : même refus que pour une règle — le nom adosse la ligne à son fichier config.d.
    if let Some(n) = b.get("name").and_then(|x| x.as_str()) {
        if let Err((code, msg)) = refuser_le_renommage_d_un_overlay("parseur", cur_managed, &cur_name, n) { return err_json(code, msg); }
    }
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "detection", &format!("modification du parseur #{id}"), CAUSE_PARSEUR_INCHANGE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<()> = (|| {
        if let Some(v) = b.get("name").and_then(|x| x.as_str()) { conn.execute("UPDATE parser SET name=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("source").and_then(|x| x.as_str()) { conn.execute("UPDATE parser SET source=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("pattern").and_then(|x| x.as_str()) { conn.execute("UPDATE parser SET pattern=?1 WHERE id=?2", params![v, id])?; }
        // P11.5-d : la case « Activée » emprunte le MÊME point unique que l'interrupteur de la ligne.
        if let Some(v) = b.get("enabled").and_then(|x| x.as_bool()) {
            conn.execute("UPDATE parser SET enabled=?1 WHERE id=?2", params![v as i64, id])?;
            persister_derogation_activation(&conn, "parser", &cur_name, cur_managed, v, &au.name)?;
        }
        // #1c garde-fou #4 : éditer un builtin (managed=0) l'ADOPTE en ad-hoc (managed=2, builtin=0) -> il ne
        // sera plus ré-écrasé par un re-seed. Overlay (managed=1) reste 1 (le fichier config.d gagne au boot).
        if cur_managed == 0 { conn.execute("UPDATE parser SET managed=2, builtin=0 WHERE id=?1", params![id])?; }
        audit_config_change(
            &conn, "config.parser.update",
            &format!("parseur #{id} modifié par {}", au.name), 2,
            &format!("parseur #{id} modifié par {}", au.name),
            &json!({ "op": "update", "kind": "parser", "id": id, "enabled": enabled_change, "actor": au.name }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        Ok(()) => rendre_apres_validation(&conn, "detection", &format!("modification du parseur #{id}"), CAUSE_PARSEUR_INCHANGE, || {
            parsers_reload(&conn, req_db_path(&st, &au).as_str());
            Json(reponse_modification_acceptee("Ce parseur", "parser", cur_managed)).into_response()
        }),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            // `P10.29-l` — phrase fixe au client (statut 500 inchangé), cause du moteur au journal seul.
            servir_l_echec_de_la_transaction_d_audit("[detection]", &format!("modification du parseur #{id}"), &e)
        }
    }
}
pub(crate) async fn parser_delete(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    crate::req_conn!(st, au, conn);
    // #1c garde-fou #4 : un builtin parseur (builtin=1) a managed=0 -> traité comme builtin (désactivation).
    // `P10.20-l` — trois issues : lu, le retrait suit ; absent, le 404 d'avant ; lecture ratée, 503
    // `CAUSE_PARSEUR_NON_SUPPRIME_NON_LU`, rien n'est supprimé, désactivé ni rechargé, la cause du moteur au journal seul.
    let lue = conn.query_row("SELECT managed FROM parser WHERE id=?1", params![id], |r| r.get::<_, i64>(0)).optional();
    let managed = match lue {
        Ok(Some(m)) => m,
        Ok(None) => return not_found("parseur introuvable"),
        Err(e) => {
            eprintln!("[detection] WARN parseur #{id} NON lu pour la suppression, rien n'est supprimé : {e}");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_PARSEUR_NON_SUPPRIME_NON_LU);
        }
    };
    match delete_managed_row_tx(&conn, "parser", "config.parser", id, managed, &au.name) {
        Ok(body) => { parsers_reload(&conn, req_db_path(&st, &au).as_str()); Json(body).into_response() }
        Err((code, msg)) => err_json(code, msg),
    }
}
/// `P10.7-f` — CE QUE L'ADMIN APPREND D'UN REPARSE DONT LE SCAN N'EST PAS ALLÉ AU BOUT. Le balayage
/// lit la table `event` BRUTE sur une fenêtre (`days`, jusqu'à 3650 j) : c'est le plus long scan du
/// dépôt sur la plus grande table, et le plafond mémoire (`hard_heap_limit`) comme le quota de
/// déversement (armés sur la connexion writer) peuvent le couper EN VOL. La phrase dit que `scanned`
/// et `matched` ne portent alors que sur le PRÉFIXE lu, jamais sur toute la fenêtre ; elle ne prétend
/// pas savoir combien d'events restent (l'énoncé est tari, personne ne les a comptés).
pub(crate) const CAUSE_REPARSE_INCOMPLET: &str = "REPARSE INCOMPLET : le parcours des events n'est \
     pas allé au bout (budget mémoire ou déversement l'a coupé). `scanned` et `matched` ne portent QUE \
     sur le préfixe lu, pas sur toute la fenêtre demandée ; combien d'events restent n'est pas connu. \
     En écriture, les changements du préfixe ont bien été appliqués (enrichissement additif, sans \
     perte) — relancer le reparse REPREND ce qu'il reste à faire. Cause : ";
/// `P10.26-s` — LE REPARSE N'ÉCRIT QUE DANS SA TRANSACTION. Mesuré le 2026-09-24 sur la forme d'avant (transaction
/// d'un autre geste laissée pendante sur l'écrivain) : le `BEGIN` ignoré laissait les `UPDATE` entrer dans la transaction
/// étrangère, le `COMMIT` la VALIDAIT, et la route rendait 200 `updated: 1`. Un `BEGIN` ou un `COMMIT` refusé rend
/// désormais ce 503 — et, depuis `P10.27-i`, un `UPDATE event` refusé aussi (la transaction est annulée avant la
/// suite) ; aucun event n'a été modifié : le reparse se relance tel quel (il n'écrase jamais un champ déjà présent, le
/// relancer n'enrichit que ce qui manque encore).
pub(crate) const CAUSE_REPARSE_NON_APPLIQUE: &str = "REPARSE NON APPLIQUÉ : la base n'a pas pris la transaction du \
     reparse (BEGIN ou COMMIT refusé, ou mise à jour d'un event refusée : verrou tenu, transaction d'un autre geste \
     pendante, base en lecture seule ou pleine, déclencheur qui refuse) — AUCUN event n'a été modifié. Relancez le reparse ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";
/// `P10.29-l` (vague BE) — la préparation du parcours des events a été refusée par la base : rien n'a été lu ni écrit.
/// Remplace le `prepare: <texte du moteur>` servi dans ce 503 ; le texte du moteur part au journal `[reparse]`.
pub(crate) const CAUSE_REPARSE_NON_PREPARE: &str = "REPARSE NON COMMENCÉ : la base a refusé de préparer le parcours des \
     events — rien n'a été lu ni écrit. Relancez le reparse ; si le refus persiste, la cause rendue par la base est au \
     journal du démon.";
/// Réapplique les parsers ACTIFS aux events DÉJÀ stockés (rétroactif). RÉSERVÉ ADMIN.
/// `dry_run:true` = compte seulement (validation UI avant d'écrire) ; `source`/`days` = portée
/// (défaut : toutes sources, 30 j). Mono-connexion : on COLLECTE d'abord (curseur lecture ouvert),
/// PUIS on UPDATE (sinon "table is locked"). Plafond mémoire CAP écritures/appel (VPS RAM serrée).
/// N'ÉCRASE jamais un champ/colonne déjà présent (même politique que l'ingestion : enrichit, sans perte).
///
/// `P10.20-j` — SES REFUS PORTENT LEUR STATUT : le rôle en 403 (la route est ouverte à l'éditeur par `rbac_gate`, ce
/// gestionnaire est la seule porte), un parcours dont la préparation échoue en 503 (rien n'a été lu ni écrit), une tâche
/// interrompue en 500 (son issue n'est pas établie). Ils étaient servis en deux cents `{error}`.
pub(crate) async fn parser_reparse(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    if !au.is_admin() { return forbidden("réservé admin"); }
    let source = b.get("source").and_then(|v| v.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let days = b.get("days").and_then(|v| v.as_i64()).filter(|&n| n > 0 && n <= 3650).unwrap_or(30);
    let dry = b.bool_field("dry_run", false);
    let cut = now() - days * 86400;
    const CAP: usize = 50000;
    let db = req_db(&st, &au);
    let db_path = req_db_path(&st, &au); // MT-KEY : parseurs de CE db_path pour le reparse
    let tenant = au.tenant.clone(); // nommé à la ligne `[reparse] WARN` d'un scan qui n'est pas allé au bout
    // `P10.26-s` — `Err` = la transaction du reparse n'a pas été prise (BEGIN, COMMIT ou un UPDATE refusé) : rien n'est écrit.
    let out = tokio::task::spawn_blocking(move || -> rusqlite::Result<(i64, i64, i64, String, Option<String>)> {
        let conn = db.lock();
        // H2 (#18 P1 TIER FROID) : quand le tier cold est ON, une donnée agée est IMMUABLE (columnarisée).
        // Un reparse dont la fenêtre `days` atteint un jour agé pourrait, pendant la columnarisation (verrou
        // relâché entre pages, FIX #3), muter une ligne déjà flushée en Parquet puis supprimée du hot -> perte
        // silencieuse de fidélité. On CLAMPE donc la borne basse à `hot_cutoff` (source unique partagée avec
        // l'aging) : le reparse ne mute QUE des lignes encore hot. DOUBLE GATE -> mode 0 byte-identique :
        // COMPILE (feature `cold_tier` : sans elle, cette ligne n'existe pas) + RUNTIME (`PLUME_COLD_TIER`,
        // testé DANS reparse_lower_bound : cold-off -> `cut` renvoyé INCHANGÉ). Reparser une donnée agée
        // exigerait une réécriture cold, HORS périmètre P1.
        // CONTRAT D'IMMUTABILITÉ COLD (source : cold_store.rs module doc « IMMUTABILITÉ COLD vs REPARSE (H2) » +
        // `age_one_day`) : aged/cold = IMMUABLE. Élargir la fenêtre de reparse au-delà de `hot_cutoff` quand le cold
        // est ON muterait une ligne DÉJÀ columnarisée puis la supprimerait du hot = perte de fidélité. Le clamp
        // ci-dessous est l'UNIQUE point de couplage reparse↔cold_store de ce sous-système (à préserver au refactor).
        // `P10.20-b` (vague AR) — fenêtre chaude non établie (réglage de rétention illisible) : 503 nommé, rien n'est lu.
        #[cfg(feature = "cold_tier")]
        let cut = match crate::cold_store::reparse_lower_bound(&conn, &load_config(), now(), cut) {
            Ok(cut) => cut,
            Err(cause) => return Ok((0, 0, 0, cause.to_string(), None)),
        };
        let mut changes: Vec<(i64, Option<String>, Option<String>, Option<String>)> = Vec::new();
        let (mut scanned, mut would) = (0i64, 0i64);
        // `P10.7-f` — le scan DISTINGUE la fin normale de l'interruption de budget. L'idiome aplati jetait
        // le `Err` de `step()` (coupe mid-scan par le plafond mémoire / le quota de déversement) et gardait
        // le préfixe déjà lu sans un mot. `parcourir_chaque` garde le MÊME flux ligne à ligne (rien de plus
        // en mémoire qu'une cause) et rend la cause du moteur quand l'énoncé n'est pas allé au bout.
        let fin: crate::query_exec::FinDeParcours;
        {
            let mut stmt = match conn.prepare(
                "SELECT id,source,message,fields,src_ip,dst_ip FROM event WHERE ts>=?1 AND (?2 IS NULL OR source=?2) ORDER BY id"
            ) {
                Ok(s) => s,
                Err(e) => {
                    // `P10.29-l` (vague BE) — la préparation refusée sert `CAUSE_REPARSE_NON_PREPARE` (phrase fixe) ; le
                    // texte du moteur part à la ligne `[reparse] WARN` avec le tenant, jamais la source demandée.
                    eprintln!("[reparse] WARN parcours des events NON préparé, rien n'est lu ni écrit (tenant '{tenant}') : {:?}", e.to_string());
                    return Ok((0, 0, 0, CAUSE_REPARSE_NON_PREPARE.to_string(), None));
                }
            };
            let rows = stmt.query_map(params![cut, source], |r| Ok((
                r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<String>>(5)?,
            )));
            fin = match rows {
                Err(e) => crate::query_exec::FinDeParcours::NonCommence { cause: e.to_string() },
                Ok(it) => crate::query_exec::parcourir_chaque(it, |row: (i64, String, String, Option<String>, Option<String>, Option<String>)| {
                    scanned += 1;
                    let (id, src, msg, fields, cur_src, cur_dst) = row;
                    let parsed = parsers_apply(&db_path, &src, &msg, fields.clone());
                    // EXTRACTEUR GÉNÉRIQUE (PARSER PHASE 1) au BACKFILL : opt-in par source (gate
                    // generic_sources). Décrypt+rewrite déjà fenêtré (days/CAP, admin, jamais au boot).
                    let base_gen = parsed.clone().or_else(|| fields.clone());
                    let newf = match extract_generic(&src, &msg, base_gen.as_deref().unwrap_or("{}")) {
                        Some(f) => Some(f),
                        None => parsed,
                    };
                    let f_changed = newf.is_some() && newf != fields;
                    let f_src = if f_changed { &newf } else { &fields };
                    let nsrc = if cur_src.as_deref().unwrap_or("").is_empty() { fields_ip(f_src) } else { None };
                    let ndst = if cur_dst.as_deref().unwrap_or("").is_empty() { fields_dst(f_src) } else { None };
                    if f_changed || nsrc.is_some() || ndst.is_some() {
                        would += 1;
                        if !dry && changes.len() < CAP {
                            changes.push((id, if f_changed { newf } else { None }, nsrc, ndst));
                        }
                    }
                }),
            };
        }
        // `P10.7-f` — un scan interrompu par le budget ne sert plus `scanned`/`matched` comme un total, jamais un
        // nombre de lignes manquantes inventé. `P10.29-l` (vague AP) — `cause_scan` porte la CLASSE de la fin
        // (`phrase_de_la_fin`), plus le texte du moteur ; celui-ci part à la ligne `[reparse] WARN` avec le tenant et le
        // nombre de lignes lues, jamais la source demandée (un texte de l'appelant) ni la fenêtre.
        let cause_scan = fin.cause().map(|c| {
            let etat = match &fin {
                crate::query_exec::FinDeParcours::NonCommence { .. } => "non commencé",
                _ => "interrompu",
            };
            eprintln!("[reparse] WARN parcours des events {etat} (tenant '{tenant}') après {scanned} ligne(s) lue(s) : {c}");
            format!("{CAUSE_REPARSE_INCOMPLET}{}", crate::handlers::alerts::phrase_de_la_fin(c))
        });
        if dry { return Ok((scanned, would, 0, String::new(), cause_scan)); }
        ouvrir_sa_transaction(&conn, "reparse", "reparse rétroactif des events")?;
        // `P10.27-i` — chaque `UPDATE` est jugé et compté : `updated` = EVENTS dont au moins une colonne a réellement
        // changé (un event à deux colonnes promues compte une fois ; un event purgé entre le parcours et l'écriture n'est
        // pas compté). Chaque `UPDATE` est JUGÉ AVANT que le suivant ne s'exécute : un refus qui fait annuler la transaction
        // par le moteur lui-même (`RAISE(ROLLBACK)`, disque plein…) laisserait sinon les `UPDATE` suivants du même event
        // tourner HORS transaction, validés d'office. Un `UPDATE` refusé annule tout le reparse : 503
        // `CAUSE_REPARSE_NON_APPLIQUE`, aucun event modifié.
        let mut mis_a_jour = 0i64;
        for (id, f, s, d) in &changes {
            let mut lignes = 0usize;
            let mut juger = |ecriture: rusqlite::Result<usize>| -> rusqlite::Result<()> {
                match ecriture {
                    Ok(k) => { lignes += k; Ok(()) }
                    Err(refus) => {
                        let _ = conn.execute_batch("ROLLBACK");
                        if !conn.is_autocommit() {
                            eprintln!("[reparse] ERREUR transaction toujours ouverte après un ROLLBACK — l'écrivain est bloqué");
                        }
                        Err(refus)
                    }
                }
            };
            if let Some(f) = f { juger(conn.execute("UPDATE event SET fields=?1 WHERE id=?2", params![f, id]))?; }
            if let Some(s) = s { juger(conn.execute("UPDATE event SET src_ip=?1 WHERE id=?2 AND (src_ip IS NULL OR src_ip='')", params![s, id]))?; }
            if let Some(d) = d { juger(conn.execute("UPDATE event SET dst_ip=?1 WHERE id=?2 AND (dst_ip IS NULL OR dst_ip='')", params![d, id]))?; }
            if lignes > 0 { mis_a_jour += 1; }
        }
        valider_la_transaction(&conn)?;
        Ok((scanned, would, mis_a_jour, String::new(), cause_scan))
    }).await;
    let out = match out {
        Ok(Ok(t)) => t,
        Ok(Err(refus)) => return refuser_le_geste_non_valide("reparse", "reparse rétroactif des events", &refus, CAUSE_REPARSE_NON_APPLIQUE),
        Err(_) => return server_err("exécution échouée : la tâche du reparse ne s'est pas terminée — son issue n'est pas établie"),
    };
    // La préparation du parcours a échoué : rien n'a été lu ni écrit, le geste se relance tel quel.
    if !out.3.is_empty() { return err_json(StatusCode::SERVICE_UNAVAILABLE, out.3); }
    let mut body = json!({ "scanned": out.0, "matched": out.1, "updated": out.2, "truncated": (out.1 as usize) > CAP, "dry_run": dry, "cap": CAP });
    // `P10.7-f` — si le scan a été coupé par le budget, le corps le DIT (`interrompu` + `cause_scan`) :
    // `scanned`/`matched` ne sont qu'un préfixe. Sans coupe, aucun de ces deux champs n'apparaît (un
    // corps qui avoue TOUJOURS n'avoue rien).
    if let Some(cause) = out.4 { body["interrompu"] = json!(true); body["cause_scan"] = json!(cause); }
    Json(body).into_response()
}
/// `P10.20-j` — la saisie écartée (motif vide, regex qui ne compile pas) est un 400 nommé, plus un deux cents `{error}`.
pub(crate) async fn parser_test(Json(b): Json<Value>) -> Response {
    let pat = b.str_field("pattern");
    let sample = b.str_field("sample");
    if pat.is_empty() { return bad_req("motif vide"); }
    let re = match regex::Regex::new(pat) { Ok(r) => r, Err(e) => return bad_req(format!("regex invalide : {e}")) };
    let mut fields = serde_json::Map::new();
    let matched = if let Some(caps) = re.captures(sample) {
        for name in re.capture_names().flatten() {
            if let Some(m) = caps.name(name) { fields.insert(name.to_string(), Value::String(m.as_str().to_string())); }
        }
        true
    } else { false };
    Json(json!({ "matched": matched, "fields": fields })).into_response()
}
/// `P10.20-j` — ses refus portent leur statut : une règle absente en 404, une requête enregistrée qui ne compile pas pour
/// l'appelant en 422 (définition inexploitable). « Évaluation échouée » reste un deux cents FORMÉ — le SQL compilé y est
/// servi à côté de la cause, et la console le lit (`web/detection_admin.js`). `P10.20-l` (vague AK) — la lecture de la
/// règle a trois issues (elle rendait `None` sur une absence COMME sur une lecture ratée, `.ok()`) : lue, l'essai suit ;
/// absente, le 404 d'avant ; lecture ratée, 503 `CAUSE_REGLE_NON_ESSAYEE_NON_LUE`, aucune requête exécutée, la cause
/// du moteur au journal seul avec l'identifiant servi — jamais la requête. Aucun 403 n'est décidé.
pub(crate) async fn rule_test(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    let row = {
        crate::req_conn!(st, au, conn);
        conn.query_row(
            "SELECT query,is_soql,op,threshold,window_s FROM rule WHERE id=?1",
            params![id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, String>(2)?, r.get::<_, f64>(3)?, r.get::<_, i64>(4)?)),
        ).optional()
    };
    let (query, is_soql, op, threshold, window_s) = match row {
        Ok(Some(x)) => x,
        Ok(None) => return not_found("règle introuvable"),
        Err(e) => {
            let (cid, refus) = err_json_et_identifiant(StatusCode::SERVICE_UNAVAILABLE, CAUSE_REGLE_NON_ESSAYEE_NON_LUE);
            eprintln!("[detection] WARN règle #{id} NON lue pour l'essai, aucune requête exécutée ({}) : {e}", cid.unwrap_or_default());
            return refus;
        }
    };
    // #45 : porte de compilation APPELANT (masque du rôle appliqué / prédicat sur champ masqué rejeté).
    let sql = match rule_sql_for_caller(&st, &au, &query, is_soql, window_s) {
        Ok(s) => s,
        Err(e) => return err_json(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    let db_path = req_db_path(&st, &au);
    let sql2 = sql.clone();
    let val = tokio::task::spawn_blocking(move || eval_value(&db_path, &sql2)).await.ok().flatten();
    match val {
        Some(v) => Json(json!({ "value": v, "fired": cmp_op(v, &op, threshold), "sql": sql })).into_response(),
        None => Json(json!({ "error": "évaluation échouée", "sql": sql })).into_response(),
    }
}

/// Teste une requête de règle NON enregistrée (validation avant création/édition).
///
/// `P10.20-j` — ses refus portent leur statut : requête vide ou qui ne compile pas en 400 (saisie écartée, comme
/// `/api/query`), SQL brut d'un non-administrateur en 403 (la phrase de `/api/query`), tâche interrompue en 500. Les
/// corps FORMÉS (la cause à côté du SQL compilé) restent des deux cents, lus par la console.
pub(crate) async fn rule_test_adhoc(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    let query = b.str_field("query").to_string();
    if query.trim().is_empty() {
        return bad_req("requête vide");
    }
    let is_soql = b.bool_field("is_soql", true);
    // #1c garde-fou #2 : le TEST ad-hoc d'une requête SQL BRUT (is_soql=false) est RÉSERVÉ ADMIN, au même
    // titre que la création/édition (validate_detection_content). Sans ce garde, un editor testerait du SQL
    // brut arbitraire (lecture read-only de TOUTES les tables : user.hash, token…) via /api/rule-test ->
    // contournement du garde-fou « SQL brut = admin only » sur la surface Règles. Le GXQL (is_soql=true)
    // reste ouvert à l'editor. Miroir exact de raw_sql_allowed (create/update).
    if !raw_sql_allowed(is_soql, &au.role) {
        return forbidden("SQL brut réservé à l'administrateur (utilisez GXQL)");
    }
    let op = b.get("op").and_then(|v| v.as_str()).unwrap_or(">").to_string();
    let threshold = b.get("threshold").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let window_s = b.i64_field("window_s", 3600);
    // #45 : porte de compilation APPELANT (masque du rôle appliqué / prédicat sur champ masqué rejeté).
    let sql = match rule_sql_for_caller(&st, &au, &query, is_soql, window_s) {
        Ok(s) => s,
        Err(e) => return bad_req(e),
    };
    let db_path = req_db_path(&st, &au);
    let sql2 = sql.clone();
    match tokio::task::spawn_blocking(move || crate::query_exec::en_classant(|| run_query(&db_path, &sql2))).await {
        Ok(Ok(v)) => {
            let val = v.get("rows").and_then(|r| r.as_array()).and_then(|a| a.first())
                .and_then(|r| r.as_array()).and_then(|r| r.last())
                .and_then(|c| c.as_f64().or_else(|| c.as_i64().map(|n| n as f64)));
            match val {
                Some(value) => Json(json!({ "value": value, "fired": cmp_op(value, &op, threshold), "sql": sql })).into_response(),
                None => Json(json!({ "error": "la requête ne renvoie pas de nombre (attendu : 1 ligne, dernière colonne numérique)", "sql": sql })).into_response(),
            }
        }
        Ok(Err(echec)) => Json(json!({ "error": cause_d_un_essai_non_execute(echec, &au.tenant), "sql": sql })).into_response(),
        Err(_) => server_err("exécution échouée"),
    }
}

/// AVEU : `P10.29-l` (vague BE) — LA CAUSE QU'UN ESSAI DE RÈGLE AD HOC SERT QUAND LE MOTEUR N'A PAS RENDU SA REQUÊTE.
/// `/api/rule-test` servait le texte de `run_query` tel quel sous `error` (énoncé cité par l'autorisateur, motif, nom de
/// table, erreur d'E/S lue comme une faute de la requête). La classe vient du producteur (`query_exec::en_classant`,
/// décidée par le CODE du moteur) et prend la phrase que sert `/api/query` pour la même classe : phrase du produit
/// (annulation, budget, lecture seule, mémoire, motif refusé) à l'octet ; support de la base
/// `CAUSE_REQUETE_NON_SERVIE_BASE_ILLISIBLE` ; base occupée `CAUSE_REQUETE_NON_SERVIE_BASE_OCCUPEE` ; tout autre refus
/// du moteur `REQUETE_REJETEE_PAR_LE_MOTEUR`. Le corps reste un deux cents `{error, sql}` (la console le lit par
/// `unRefusServiEnDeuxCents`, `web/detection_admin.js`). Hors phrase du produit, une ligne `[detection] WARN` nomme la
/// classe, le tenant de l'appelant et la NATURE de l'échec (code SQLite), jamais son texte : il peut citer la requête,
/// donc une valeur cherchée (un nom de compte).
fn cause_d_un_essai_non_execute(echec: crate::query_exec::EchecDeRequete, tenant: &str) -> String {
    use crate::handlers::query::{CAUSE_REQUETE_NON_SERVIE_BASE_ILLISIBLE, CAUSE_REQUETE_NON_SERVIE_BASE_OCCUPEE, REQUETE_REJETEE_PAR_LE_MOTEUR};
    use crate::query_exec::EchecDeRequete as Echec;
    let (classe, nature, phrase) = match echec {
        Echec::Produit(phrase) => return phrase,
        Echec::Support { nature, .. } => ("erreur du support de la base", nature, CAUSE_REQUETE_NON_SERVIE_BASE_ILLISIBLE),
        Echec::Occupee { nature, .. } => ("base occupée", nature, CAUSE_REQUETE_NON_SERVIE_BASE_OCCUPEE),
        Echec::Moteur { nature, .. } => ("requête rejetée par le moteur", nature, REQUETE_REJETEE_PAR_LE_MOTEUR),
    };
    eprintln!("[detection] WARN essai de règle non exécuté, {classe} (/api/rule-test, tenant '{tenant}') : {nature}");
    phrase.to_string()
}
