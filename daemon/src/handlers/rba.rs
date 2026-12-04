//! Risk-Based Alerting (#24, modèle Splunk ES RBA) — FONDATION. Au lieu d'UNE alerte par détection, les
//! détections CONTRIBUENT du RISQUE à des ENTITÉS (user/host/ip/…) via `risk_event` ; le risque S'ACCUMULE
//! par entité sur une fenêtre, matérialisé PAR ENTITÉ dans `risk_rollup` (score cumulé, tactiques MITRE
//! distinctes, vélocité) ; quand une entité franchit un seuil (cumul, ≥N tactiques, ou vélocité) on lève
//! UNE alerte risk-based DÉDUPLIQUÉE pour cette entité -> réduit la fatigue d'alerte sans perdre le signal.
//!
//! DISCIPLINE (miroir host_rollup / IOC_SET) : `risk_rollup` est RECONSTRUIT dans la boucle rollup depuis la
//! PETITE table `risk_event` (dédup + rétention -> bornée), JAMAIS depuis un scan de `event`. La LECTURE
//! (/api/risk/entities) sert le rollup en O(entités-risquées), ZÉRO scan. La reconstruction FENÊTRÉE gère le
//! DECAY (les vieilles contributions sortent de la fenêtre) sans purge de ligne — servie à la lecture.
//!
//! INVARIANT ABSOLU mode 0 (comme #23) : aucune règle risk seedée + IOC store vide -> AUCUN `risk_event`
//! n'est jamais émis -> `risk_rollup` vide -> AUCUNE alerte risk -> détection/ingest byte-identiques. RBA
//! s'ACTIVE par la DONNÉE (une règle passée en mode risk, ou un IOC importé), jamais par un flag.
use crate::*;
use rusqlite::OptionalExtension;
use std::collections::{HashMap, HashSet};

// ============================================================================================
// CONFIG (tuning — tous surchargables par l'environnement ; défauts CONSERVATEURS pour la fondation).
// Décisions à confirmer par l'opérateur : seuils par défaut, score d'une contribution ti, politique de sévérité.
// ============================================================================================

/// Fenêtre d'ACCUMULATION du risque (s) : le rollup n'agrège que `risk_event` de [now-window, now] -> decay.
fn risk_window_s(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_RISK_WINDOW_S", "86400").parse().unwrap_or(86400).max(60)
}
/// Sous-fenêtre de VÉLOCITÉ (s) : score « chaud » = somme des contributions des dernières `vel_window` s.
fn risk_velocity_window_s(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_RISK_VELOCITY_WINDOW_S", "3600").parse().unwrap_or(3600).max(60)
}
/// Seuil de CUMUL : entité dont le score cumulé sur la fenêtre >= ce seuil -> alerte risk.
fn risk_score_threshold(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_RISK_SCORE_THRESHOLD", "100").parse().unwrap_or(100).max(1)
}
/// Seuil de TACTIQUES distinctes : entité touchée par >= N techniques MITRE distinctes -> alerte. 0 = off.
fn risk_tactics_threshold(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_RISK_TACTICS_THRESHOLD", "3").parse().unwrap_or(3).max(0)
}
/// Seuil de VÉLOCITÉ : score chaud (sous-fenêtre) >= ce seuil -> alerte (rafale). 0 = off.
fn risk_velocity_threshold(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_RISK_VELOCITY", "50").parse().unwrap_or(50).max(0)
}
/// Score d'une contribution THREAT-INTEL (composition #23->#24). 0 = composition ti->risk DÉSACTIVÉE.
fn risk_ti_score(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_RISK_TI_SCORE", "20").parse().unwrap_or(20).max(0)
}
/// Granularité de dédup d'une contribution ti (s) : une entité reçoit AU PLUS une contribution ti par bucket
/// -> un scanner qui matche un IOC = ~1 apport/heure, pas 10 000 (émission bornée sous attaque bruyante).
fn risk_ti_bucket_s(conf: &HashMap<String, String>) -> i64 {
    cfg(conf, "PLUME_RISK_TI_BUCKET_S", "3600").parse().unwrap_or(3600).max(1)
}

// ============================================================================================
// STORE — insertion d'une contribution de risque (dédup borné via INSERT OR IGNORE).
// ============================================================================================

/// `P10.20-b` / `P10.32-x` — LES TROIS ISSUES D'UNE CONTRIBUTION DE RISQUE. `risk_event_insert` rend `false` pour
/// « déjà posée » (dédup, `Ok(0)`) comme pour « refusée » (`Err`) : ses appelants planifiés (corrélations, lignes de
/// base, règles de risque) jetaient ce booléen puis avançaient leur état, et une contribution refusée était perdue
/// sans trace. Les trois issues sont distinguées ici ; seule `Refusee` est un refus, la dédup vaut entrée.
#[derive(Debug)]
pub(crate) enum IssueDeLaContribution {
    /// Une ligne écrite.
    Ecrite,
    /// Écartée par la dédup (`INSERT OR IGNORE` qui rend `Ok(0)`) : déjà posée à un passage antérieur, elle vaut entrée.
    DejaPosee,
    /// Refusée par le moteur (verrou, disque, déclencheur) : la contribution n'existe pas. La cause va au journal seul.
    Refusee(rusqlite::Error),
}

/// Insère UNE contribution de risque et rend son issue (`IssueDeLaContribution`). `dedup` (Some) -> INSERT OR IGNORE
/// (déjà posée = no-op, borne l'émission) ; None -> insertion toujours (l'index UNIQUE est PARTIEL WHERE dedup IS NOT
/// NULL). `rule_id` None pour les contributions ti/manuelles.
#[allow(clippy::too_many_arguments)]
pub(crate) fn risk_event_contribuer(
    conn: &Connection, ts: i64, entity_type: &str, entity: &str, score: i64, source: &str,
    rule_id: Option<i64>, reason: &str, mitre: &str, severity: i64, env_id: &str, dedup: Option<&str>,
) -> IssueDeLaContribution {
    match conn.execute(
        "INSERT OR IGNORE INTO risk_event(ts,entity_type,entity,risk_score,source,rule_id,reason,mitre,severity,env_id,dedup) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![ts, entity_type, entity, score, source, rule_id, reason, mitre, severity, env_id, dedup],
    ) {
        Ok(0) => IssueDeLaContribution::DejaPosee,
        Ok(_) => IssueDeLaContribution::Ecrite,
        Err(e) => IssueDeLaContribution::Refusee(e),
    }
}

/// COMPOSITION #23->#24 — un match threat-intel (à l'ingest, sous le lock writer, DANS la transaction du
/// batch) CONTRIBUE du risque à l'entité de l'IOC. Dédup par (entity, bucket horaire) -> émission bornée.
/// INERTE en mode 0 : jamais appelée (aucun IOC -> aucun hit). `PLUME_RISK_TI_SCORE=0` désactive la compo.
///
/// `P10.20-b` (vague AS) — LE REFUS EST DIT. Le booléen de `risk_event_insert` était jeté : une contribution refusée par
/// le moteur (verrou, disque, déclencheur) se perdait sans trace. L'issue de `risk_event_contribuer` est lue : `Ecrite`
/// et `DejaPosee` (dédup du bucket) se taisent comme avant ; `Refusee` écrit UNE ligne `[risk] WARN` à phrase fixe, la
/// cause du moteur seule — ni l'entité, ni l'indicateur, ni la source du flux. La ligne n'affirme rien qu'elle n'ait
/// relu : un refus d'énoncé (déclencheur, contrainte) laisse la transaction du lot ouverte, mais sur `SQLITE_FULL`,
/// `IOERR`, `NOMEM` ou un `RAISE(ROLLBACK)` le moteur peut l'avoir annulée de lui-même. L'état est donc relu par
/// `is_autocommit()` (avant l'écriture, puis après le refus) et la phrase dit lequel des trois cas : transaction
/// englobante encore ouverte, transaction englobante annulée par le moteur, aucune transaction englobante.
pub(crate) fn ti_risk_contribution(conn: &Connection, hit: &TiHit, ts: i64, env_id: &str) {
    let conf = load_config();
    let score = risk_ti_score(&conf);
    if score == 0 {
        return; // composition ti->risk explicitement désactivée
    }
    let bucket = ts / risk_ti_bucket_s(&conf);
    let dedup = format!("risk:ti:{}:{}:{}", hit.entity_type, hit.entity, bucket);
    let reason = format!("threat-intel match ({})", hit.source);
    let en_transaction = !conn.is_autocommit();
    match risk_event_contribuer(conn, ts, &hit.entity_type, &hit.entity, score, "ti", None, &reason, "", hit.severity, env_id, Some(&dedup)) {
        IssueDeLaContribution::Ecrite | IssueDeLaContribution::DejaPosee => {}
        IssueDeLaContribution::Refusee(e) => {
            let transaction = match (en_transaction, conn.is_autocommit()) {
                (true, false) => "la transaction englobante reste ouverte",
                (true, true) => "la transaction englobante a été ANNULÉE par le moteur",
                (false, _) => "aucune transaction englobante",
            };
            eprintln!("[risk] WARN contribution de risque threat-intel NON écrite : refusée par le moteur ({e}) — l'entité ne reçoit pas ce score ; {transaction}");
        }
    }
}

// ============================================================================================
// ANNOTATION RISK sur les RÈGLES — run_risk_rules (planificateur, à côté de run_due_rules ; les règles
// risk sont EXCLUES de run_due_rules -> elles ne lèvent PAS d'alerte scalaire par tir : « instead of »).
// ============================================================================================

/// `P10.31-j` — LA REPRISE DE VERROU QUI ÉCRIT dans `run_risk_rules` (phase 3), nommée pour les témoins.
pub(crate) const SITE_CONTRIBUTIONS_ET_ETAT_DU_RISQUE: &str = "contributions et last_run";

/// Évalue les règles DUES en MODE RISK (risk_score>0) : exécute la requête (attendue en `… | stats count by
/// <entity>`) et CONTRIBUE risk_score points à CHAQUE entité de la colonne `risk_entity_field`, typée
/// `risk_entity_type`. Dédup par (règle, entité, bucket-de-fenêtre) -> une contribution par entité/fenêtre.
/// 3 phases (calquées sur run_due_rules) : collecte sous lock -> éval hors lock (pool lecture) -> écriture
/// groupée sous lock. MODE 0 : aucune règle risk -> `due` vide -> retour immédiat (0 travail).
/// REND SON BILAN (`P4.1-r`, même contrat que `run_due_rules`) : `Illisible` si la liste des règles de
/// risque dues n'a pas pu être lue, `Lue(n)` = règles dues qui n'ont PAS contribué ce tick faute d'avoir
/// pu être évaluées (ligne indécodable, sans entité cible, compilation refusée, requête en échec, champ
/// d'entité absent du résultat). Avant : chacune était sautée en avançant `last_run`, indiscernable
/// d'une règle évaluée qui ne rapporte rien. `P10.20-b` : compte aussi une règle dont une contribution au moins a
/// été refusée par le moteur (une par règle, `last_run` non avancé ; la dédup n'est pas un refus).
/// `P10.31-j` — `Illisible` aussi, nommant « règles de risque », si l'écrivain porte une transaction orpheline quand la
/// phase 3 reprend le verrou : aucune contribution ni `last_run` écrits. L'aveu dit « après la compilation ou
/// l'évaluation » si une règle due au moins a été compilée, et qu'aucun élément dû n'a été compilé ni évalué sinon (toutes
/// sans cible).
pub(crate) fn run_risk_rules(db: &Arc<Mutex<Connection>>, db_path: &str) -> crate::bilan_de_tick::BilanDeTick {
    let now_ts = now();
    let mut abandonnees = 0u32;
    // Phase 1 : collecte des règles risk DUES (enabled + risk_score>0 + intervalle écoulé).
    let due: Vec<(i64, String, String, bool, i64, i64, i64, String, String, String)> = {
        let conn = db.lock();
        let mut stmt = match conn.prepare(
            "SELECT id,name,query,is_soql,window_s,severity,risk_score,COALESCE(mitre,''),\
                    COALESCE(risk_entity_type,''),COALESCE(risk_entity_field,'') \
             FROM rule WHERE enabled=1 AND COALESCE(risk_score,0)>0 \
               AND (last_run IS NULL OR ?1 - last_run >= interval_s)",
        ) {
            Ok(s) => s,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("règles de risque", &e),
        };
        let rows = match stmt.query_map(params![now_ts], |r| {
            Ok((
                r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)? != 0,
                r.get::<_, i64>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?, r.get::<_, String>(7)?,
                r.get::<_, String>(8)?, r.get::<_, String>(9)?,
            ))
        }) {
            Ok(r) => r,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("règles de risque", &e),
        };
        let mut due = Vec::new();
        for r in rows {
            match r {
                Ok(x) => due.push(x),
                Err(_) => abandonnees += 1, // ligne indécodable : une règle non évaluée, comptée
            }
        }
        due
    };
    if due.is_empty() {
        return crate::mesure_environnement::Mesure::Lue(abandonnees);
    }
    // Phase 2 : évalue chaque règle (connexion lecture, hors lock) -> liste de contributions.
    struct Contrib { rule_id: i64, entity_type: String, entity: String, score: i64, reason: String, mitre: String, severity: i64, window_s: i64 }
    let mut contribs: Vec<Contrib> = Vec::new();
    let ran: Vec<i64> = due.iter().map(|d| d.0).collect();
    // `P10.31-j` — une règle due au moins a-t-elle atteint sa compilation ce tick ? Une règle sans cible est comptée et
    // sautée AVANT : si toutes les dues sont dans ce cas, rien n'a été compilé ni évalué, et l'aveu de la reprise le dit.
    let mut une_regle_compilee = false;
    for (id, name, query, is_soql, window_s, severity, risk_score, mitre, etype, efield) in &due {
        // Sans entité cible (type/champ), impossible d'attribuer le risque -> aucune contribution (fail-safe),
        // mais une règle de risque sans cible est une règle qui ne contribuera JAMAIS : comptée.
        if etype.is_empty() || efield.is_empty() {
            abandonnees += 1;
            continue;
        }
        une_regle_compilee = true;
        let sql = match rule_sql(query, *is_soql, *window_s) {
            Ok(s) => s,
            Err(_) => {
                abandonnees += 1;
                continue;
            }
        };
        let v = match run_query(db_path, &sql) {
            Ok(v) => v,
            Err(_) => {
                abandonnees += 1;
                continue;
            }
        };
        // `run_query` rend TOUJOURS `columns` et `rows` ; une réponse sans l'un des deux est une forme
        // inconnue, donc une évaluation qu'on n'a pas su lire — comptée comme telle.
        let (cols, rows) = match (v.get("columns").and_then(|c| c.as_array()), v.get("rows").and_then(|r| r.as_array())) {
            (Some(c), Some(r)) => (c, r),
            _ => {
                abandonnees += 1;
                continue;
            }
        };
        // Index de la colonne entité (par NOM = risk_entity_field). Absente du résultat -> la règle ne peut
        // attribuer AUCUN risque, et ce n'est pas « rien à signaler » : c'est une règle mal configurée, comptée.
        let idx = match cols.iter().position(|c| c.as_str() == Some(efield.as_str())) {
            Some(i) => i,
            None => {
                abandonnees += 1;
                continue;
            }
        };
        for row in rows {
            let cell = row.as_array().and_then(|a| a.get(idx));
            // Une cellule vide ou nulle n'est pas un échec d'évaluation : c'est une ligne SANS entité, à
            // laquelle aucun risque ne peut être attribué. La branche rend une VALEUR (vide), le filtre suit.
            let entity = match cell {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            };
            if entity.is_empty() {
                continue; // entité vide/nulle -> aucune contribution (ce n'est pas un abandon de la règle)
            }
            contribs.push(Contrib {
                rule_id: *id, entity_type: etype.clone(), entity, score: *risk_score,
                reason: name.clone(), mitre: mitre.clone(), severity: *severity, window_s: *window_s,
            });
        }
    }
    // Phase 3 : écritures groupées sous un seul verrou (contributions dédupliquées + avance de last_run).
    // `P10.31-j` — la phase 2 a tourné hors du verrou : sonde reprise avant d'écrire (une orpheline vue = tick aveugle).
    // Aucune règle due compilée (toutes sans cible) : l'aveu est celui de la reprise sans évaluation, comme la phase 3 de
    // `run_due_rules` et les lignes de base ; avec une règle compilée au moins (même refusée), celui d'après l'évaluation.
    let sondee = if une_regle_compilee {
        crate::server::boucles_de_fond::ecrivain_sonde_avant_les_ecritures(db, "règles de risque", SITE_CONTRIBUTIONS_ET_ETAT_DU_RISQUE)
    } else {
        crate::server::boucles_de_fond::ecrivain_sonde_avant_les_ecritures_sans_evaluation(db, "règles de risque", SITE_CONTRIBUTIONS_ET_ETAT_DU_RISQUE)
    };
    let conn = match sondee {
        Ok(c) => c,
        Err(aveugle) => return aveugle,
    };
    // `P10.20-b` / `P10.32-x` — LA CONTRIBUTION D'ABORD, L'ÉTAT ENSUITE. Avant, l'issue de chaque contribution était jetée
    // et `last_run` avançait pour toutes les règles évaluées : une contribution refusée par le moteur était perdue pour ce
    // passage (rejouée seulement si la requête la ramène encore à l'intervalle suivant), sans trace. Une règle dont une
    // contribution est refusée n'avance plus `last_run` (elle est due dès le tick suivant, sans pas de reprise), compte UN
    // abandon quel que soit le nombre de ses refus, et dit la cause du moteur sur une ligne de journal (une par règle).
    // La dédup (`DejaPosee`) vaut entrée : rien à rejouer.
    let mut refusees: Vec<i64> = Vec::new();
    for c in &contribs {
        let bucket = if c.window_s > 0 { now_ts / c.window_s } else { now_ts };
        let dedup = format!("risk:rule{}:{}:{}", c.rule_id, c.entity, bucket);
        match risk_event_contribuer(&conn, now_ts, &c.entity_type, &c.entity, c.score, "rule", Some(c.rule_id), &c.reason, &c.mitre, c.severity, "prod", Some(&dedup)) {
            IssueDeLaContribution::Refusee(e) => {
                if !refusees.contains(&c.rule_id) {
                    eprintln!("[detection] WARN règle de risque #{} : une contribution de risque n'a pas pu être écrite ({e}) — last_run n'avance pas, la règle est due dès le tick suivant", c.rule_id);
                    refusees.push(c.rule_id);
                }
            }
            IssueDeLaContribution::Ecrite | IssueDeLaContribution::DejaPosee => {}
        }
    }
    abandonnees += u32::try_from(refusees.len()).unwrap_or(u32::MAX);
    for id in ran.iter().filter(|id| !refusees.contains(id)) {
        let _ = conn.execute("UPDATE rule SET last_run=?1 WHERE id=?2", params![now_ts, id]);
    }
    crate::mesure_environnement::Mesure::Lue(abandonnees)
}

// ============================================================================================
// #3 — MAPPING TECHNIQUE->TACTIQUE ATT&CK (exposé en SQL). Enregistre la fonction scalaire
// `attack_tactic(technique) -> tactique` sur la connexion (idempotent : create_scalar_function REMPLACE).
// Le mapping curé vit dans guatx_core::attack (pur, testé côté cœur, partagé Plume/Forge). Fallback :
// technique NON curée -> l'ID technique brut (jamais un sous-comptage des tactiques distinctes) ; entrée
// vide/NULL -> '' (exclue par NULLIF). DÉTERMINISTE -> utilisable dans GROUP BY / COUNT(DISTINCT).
// ============================================================================================
fn register_attack_tactic(conn: &Connection) {
    use rusqlite::functions::FunctionFlags;
    let _ = conn.create_scalar_function(
        "attack_tactic",
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        move |ctx| {
            let tid = match ctx.get_raw(0) {
                rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                _ => return Ok(String::new()), // NULL / non-texte -> vide (NULLIF l'exclut du DISTINCT)
            };
            if tid.trim().is_empty() {
                return Ok(String::new());
            }
            Ok(guatx_core::attack::tactic_for_technique(&tid)
                .map(|s| s.to_string())
                .unwrap_or(tid)) // technique non curée -> ID brut (bucket distinct, jamais un sous-comptage)
        },
    );
}

// ============================================================================================
// ACCUMULATION + DÉCLENCHEMENT — rollup_risk (piggyback rollup_events / retention_run).
// ============================================================================================

/// `P10.31-s` — LA PHRASE JUSTE D'UNE ÉCRITURE REFUSÉE PAR LA RECONSTRUCTION DE `risk_rollup`. `tick_aveugle` dit « liste
/// des éléments dus illisible » : vrai pour une LECTURE ratée, faux pour un `SAVEPOINT`, un `DELETE`, un `INSERT` ou un
/// `RELEASE` refusés. La phrase est construite ICI ; l'étiquette `cause` reste `cause_sql(e)`, donc dans l'ensemble
/// fermé `mesure_environnement::CAUSES` (aucune étiquette Prometheus neuve).
///
/// `P10.31-j` — le bilan PUBLIÉ ne porte plus le texte du moteur : il part au journal du démon (`aveu_du_moteur`).
fn tick_ecriture_du_rollup_refusee(sujet: &str, e: &rusqlite::Error) -> crate::bilan_de_tick::BilanDeTick {
    let tete = format!("{sujet} : écriture refusée, aucune alerte de risque évaluée ce tick");
    crate::bilan_de_tick::aveu_du_moteur(
        crate::bilan_de_tick::cause_sql(e),
        format!("{tete} ({})", crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL),
        &format!("{tete} ({e})"),
    )
}

/// MATÉRIALISE `risk_rollup` (agrégat par entité sur la fenêtre) puis évalue les incidents de risque.
/// RECONSTRUCTION à blanc depuis `risk_event` (petite table) : gère le DECAY (fenêtre glissante) sans purge.
/// FAST PATH mode 0 : ni risk_event, ni risk_rollup, ni alerte risk ouverte -> retour immédiat (1 point-read).
/// REND LE BILAN de l'évaluation des incidents de risque (`P4.1-r`) : `Illisible` si `risk_rollup` ou les
/// alertes ouvertes n'ont pas pu être lues (aucun seuil n'a été jugé), `Lue(n)` = lignes du rollup
/// indécodables, donc des entités dont le risque n'a PAS été jugé ce tick. Mode 0 : `Lue(0)`.
pub(crate) fn rollup_risk(conn: &Connection) -> crate::bilan_de_tick::BilanDeTick {
    register_attack_tactic(conn);   // #3 : SQL scalar attack_tactic(technique)->tactique (idempotent, cheap)
    // `P10.20-b` (rang trois) — LES TROIS SONDES SONT LUES, ET UNE SONDE RATÉE N'EST PAS UN « NON ». `EXISTS` rend
    // TOUJOURS une ligne : un `Err` ici n'est jamais « aucune donnée », c'est une table qui n'a pas répondu. La forme
    // d'avant (`unwrap_or(false)`) servait alors le fast-path `Lue(0)` — un tick vert sans risque jugé — ou, sonde
    // `risk_event` seule ratée, laissait la reconstruction vider le rollup puis RÉSOUDRE les alertes ouvertes.
    // Chaque sonde est un `query_row` EN CLAIR (pas de closure intermédiaire qui rendrait un `Result` à l'appelant) :
    // la garde lecture-unique voit ainsi la forme d'avant (`.unwrap_or(false)`) si elle revient sur l'un des trois sites.
    let has_events: bool = match conn.query_row("SELECT EXISTS(SELECT 1 FROM risk_event)", [], |r| r.get(0)) {
        Ok(b) => b,
        Err(e) => return crate::bilan_de_tick::tick_aveugle("incidents de risque (sonde risk_event)", &e),
    };
    let has_rollup: bool = match conn.query_row("SELECT EXISTS(SELECT 1 FROM risk_rollup)", [], |r| r.get(0)) {
        Ok(b) => b,
        Err(e) => return crate::bilan_de_tick::tick_aveugle("incidents de risque (sonde risk_rollup)", &e),
    };
    if !has_events && !has_rollup {
        // Aucune donnée de risque : ne reste que le cas-limite d'une alerte risk ouverte à résoudre.
        let has_alert: bool = match conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM alert WHERE dedup LIKE 'risk-%' AND status IN ('new','ack'))",
            [],
            |r| r.get(0),
        ) {
            Ok(b) => b,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("incidents de risque (sonde des alertes ouvertes)", &e),
        };
        if !has_alert {
            return crate::mesure_environnement::Mesure::Lue(0); // mode 0 : NO-OP strict, et c'est un VRAI zéro (trois sondes LUES)
        }
    }
    let conf = load_config();
    let n = now();
    let from = n - risk_window_s(&conf);
    let hot_from = n - risk_velocity_window_s(&conf);
    // Reconstruction : DELETE (petite table) puis INSERT...SELECT agrégé (bornes i64 formatées, pas
    // d'injection). distinct_tactics = TACTIQUES ATT&CK distinctes (#3 : `attack_tactic(mitre)` mappe la
    // technique -> sa tactique primaire ; deux techniques d'une même tactique ne comptent qu'UNE fois =
    // vraie largeur de kill-chain). Fallback dans attack_tactic : technique non curée -> l'ID technique
    // lui-même (jamais un sous-comptage vs. la fondation). `tactics` reste la liste des TECHNIQUES (jointure
    // couverture /api/coverage/detections sur `mitre` + first_mitre de l'alerte inchangés). score_hot/
    // contrib_hot = vélocité.
    // `P10.20-b` (rang trois) — LA RECONSTRUCTION EST UNE SEULE ÉCRITURE, JUGÉE. La forme d'avant avalait le `DELETE` et
    // l'`INSERT` (`let _`) : un `DELETE` passé suivi d'un `INSERT` refusé laissait `risk_rollup` VIDE, aucune entité ne
    // franchissait de seuil, et la boucle de résolution FERMAIT toutes les alertes de risque ouvertes sous un bilan
    // `Lue(0)` vert — une panne d'écriture résolvait de vraies alertes. Ici les deux écritures vivent dans un SAVEPOINT :
    // il ouvre une transaction sur un écrivain libre, et sur un écrivain qui en porte déjà une (étrangère) il n'annule
    // QUE ses propres écritures (`ROLLBACK TO` + `RELEASE`, jamais un `ROLLBACK` de la transaction d'un autre :
    // décision de l'exploitant `P10.27-z`). Un refus rend le tick AVEUGLE et nommé, le rollup d'avant est CONSERVÉ, et
    // `risk_incidents_eval` n'est PAS joué : aucune alerte ouverte n'est résolue sur un rollup qu'on n'a pas su écrire.
    const PT: &str = "rollup_risk_reconstruction";
    if let Err(e) = conn.execute_batch(&format!("SAVEPOINT {PT}")) {
        return tick_ecriture_du_rollup_refusee("incidents de risque (reconstruction du rollup non ouverte)", &e);
    }
    let reconstruire = || -> rusqlite::Result<()> {
        conn.execute("DELETE FROM risk_rollup", [])?;
        conn.execute(
            &format!(
                "INSERT INTO risk_rollup(entity_type,entity,env_id,score,contrib,distinct_tactics,tactics,score_hot,contrib_hot,max_severity,first_ts,last_ts,updated) \
                 SELECT entity_type, entity, COALESCE(env_id,'prod'), \
                        SUM(risk_score), COUNT(*), \
                        COUNT(DISTINCT NULLIF(attack_tactic(mitre),'')), \
                        COALESCE(GROUP_CONCAT(DISTINCT NULLIF(mitre,'')),''), \
                        SUM(CASE WHEN ts >= {hot_from} THEN risk_score ELSE 0 END), \
                        SUM(CASE WHEN ts >= {hot_from} THEN 1 ELSE 0 END), \
                        MAX(severity), MIN(ts), MAX(ts), {n} \
                 FROM risk_event WHERE ts >= {from} \
                 GROUP BY entity_type, entity, COALESCE(env_id,'prod')"
            ),
            [],
        )?;
        Ok(())
    };
    let ecrit = reconstruire().and_then(|()| conn.execute_batch(&format!("RELEASE {PT}")));
    if let Err(e) = ecrit {
        // Annule les SEULES écritures de ce savepoint et le ferme ; un refus ici n'est pas une information de plus.
        let _ = conn.execute_batch(&format!("ROLLBACK TO {PT}; RELEASE {PT}"));
        return tick_ecriture_du_rollup_refusee(
            "incidents de risque (reconstruction du rollup refusée, rollup d'avant conservé)",
            &e,
        );
    }
    risk_incidents_eval(conn, &conf, n)
}

/// Sévérité (0..4) d'une alerte risk : palier haut (4) si score très au-delà du seuil OU tactiques largement
/// dépassées ; sinon 3 ; toujours >= la sévérité max des contributions. Politique à confirmer par l'opérateur.
fn risk_alert_severity(score: i64, distinct_tactics: i64, score_thr: i64, tactics_thr: i64, max_sev: i64) -> i64 {
    let base = if score >= 2 * score_thr || (tactics_thr > 0 && distinct_tactics >= tactics_thr + 2) { 4 } else { 3 };
    base.max(max_sev).min(4)
}

/// Évalue les incidents de risque depuis `risk_rollup` : pour chaque entité franchissant un seuil (cumul,
/// tactiques distinctes, ou vélocité), lève UNE alerte DÉDUPLIQUÉE (`risk-<type>-<entity>`) via INSERT OR
/// IGNORE (mécanique run_due_rules) ; rafraîchit une alerte ouverte SANS renotifier ; RÉSOUT les alertes
/// risk ouvertes dont l'entité ne franchit plus aucun seuil (retombée sous la fenêtre / le seuil).
fn risk_incidents_eval(conn: &Connection, conf: &HashMap<String, String>, n: i64) -> crate::bilan_de_tick::BilanDeTick {
    let score_thr = risk_score_threshold(conf);
    let tactics_thr = risk_tactics_threshold(conf);
    let vel_thr = risk_velocity_threshold(conf);
    let mut abandonnees = 0u32;
    // `P10.31-s` — UNE ENTITÉ NON JUGÉE N'EST PAS UNE ENTITÉ RETOMBÉE. La forme d'avant décodait la ligne d'un bloc :
    // une colonne indécodable (un `risk_score` réel somme un `score` réel) comptait l'entité abandonnée, mais son
    // entité n'entrait pas dans `crossing`, et la boucle de résolution RÉSOLVAIT son alerte ouverte (`dedup=NULL`)
    // sous un bilan `Lue(1)`. La CLÉ (`entity_type`, `entity`) est donc lue À PART : une ligne dont seule la mesure
    // est indécodable range sa clé dans `non_jugees`, exclue de la résolution ; une ligne dont même la clé est
    // illisible ne dit pas QUELLE alerte elle protège, et la résolution entière est SUSPENDUE ce tick (aveu nommé).
    let mut non_jugees: HashSet<String> = HashSet::new();
    // (motif, erreur) : la clé d'une ligne indécodable, OU le balayage lui-même interrompu (erreur de pas) — deux causes,
    // deux phrases, une même conséquence (on ne sait pas quelles entités n'ont pas été lues).
    let mut cle_illisible: Option<(&'static str, rusqlite::Error)> = None;
    let rows: Vec<(String, String, i64, i64, i64, i64, String, i64)> = {
        let mut st = match conn.prepare(
            "SELECT entity_type,entity,score,contrib,distinct_tactics,score_hot,tactics,max_severity FROM risk_rollup",
        ) {
            Ok(s) => s,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("incidents de risque", &e),
        };
        type Mesures = (i64, i64, i64, i64, String, i64);
        let it = match st.query_map([], |r| {
            let cle = (|| -> rusqlite::Result<(String, String)> { Ok((r.get(0)?, r.get(1)?)) })();
            let mesures = (|| -> rusqlite::Result<Mesures> {
                Ok((r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
            })();
            Ok((cle, mesures))
        }) {
            Ok(x) => x,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("incidents de risque", &e),
        };
        let mut lues = Vec::new();
        for r in it {
            match r {
                Ok((Ok((etype, entity)), Ok((score, contrib, dt, score_hot, tactics, max_sev)))) => {
                    lues.push((etype, entity, score, contrib, dt, score_hot, tactics, max_sev))
                }
                Ok((Ok((etype, entity)), Err(_))) => {
                    abandonnees += 1; // une entité dont le risque n'est PAS jugé ce tick, comptée…
                    non_jugees.insert(format!("risk-{etype}-{entity}")); // …et dont l'alerte ouverte est GARDÉE
                }
                Ok((Err(e), _)) => {
                    abandonnees += 1;
                    if cle_illisible.is_none() {
                        cle_illisible = Some(("clé d'entité indécodable dans risk_rollup", e));
                    }
                }
                Err(e) => {
                    // ERREUR DE PAS : le balayage s'arrête ici, les lignes suivantes ne sont JAMAIS lues ; leurs entités
                    // ne sont ni dans `crossing` ni dans `non_jugees`, la résolution doit donc être suspendue.
                    abandonnees += 1;
                    if cle_illisible.is_none() {
                        cle_illisible = Some(("lecture de risk_rollup interrompue en cours de balayage", e));
                    }
                }
            }
        }
        lues
    };
    // `P10.31-s` — LES ÉCRITURES DE L'ÉVALUATION SONT JUGÉES. Avant, les trois (`INSERT OR IGNORE`, rafraîchissement,
    // résolution) étaient avalées : une alerte non levée, non rafraîchie ou non résolue passait sous un bilan vert. Un
    // `INSERT OR IGNORE` à zéro ligne est une alerte DÉJÀ ouverte (dédup), pas un refus ; seul un `Err` en est un. Un
    // refus n'interrompt pas les autres entités : il est compté, et le bilan l'avoue avec sa propre phrase.
    let mut refusees = 0u32;
    let mut premier_refus: Option<(&'static str, rusqlite::Error)> = None;
    let mut juger = |quoi: &'static str, r: rusqlite::Result<usize>| {
        if let Err(e) = r {
            refusees += 1;
            if premier_refus.is_none() {
                premier_refus = Some((quoi, e));
            }
        }
    };
    let mut crossing: HashSet<String> = HashSet::new();
    for (etype, entity, score, contrib, dt, score_hot, tactics, max_sev) in &rows {
        // `P11.17-f` — LE MÊME PRÉDICAT QUE LA PASTILLE ET QUE LE COMPTE DE LA ROUTE. Les trois
        // déclencheurs restent calculés parce que le MOTIF de l'alerte les nomme un à un ; la DÉCISION,
        // elle, passe par l'écrit unique. Sans quoi le panneau pourrait annoncer un nombre d'entités
        // au-dessus d'un seuil que le moteur d'alerte ne partagerait pas.
        let trig_score = *score >= score_thr;
        let trig_tactics = tactics_thr > 0 && *dt >= tactics_thr;
        let trig_vel = vel_thr > 0 && *score_hot >= vel_thr;
        if !risk_over_threshold(*score, *dt, *score_hot, score_thr, tactics_thr, vel_thr) {
            continue;
        }
        let dedup = format!("risk-{}-{}", etype, entity);
        crossing.insert(dedup.clone());
        let mut why: Vec<String> = Vec::new();
        if trig_score { why.push(format!("score {score}≥{score_thr}")); }
        if trig_tactics { why.push(format!("{dt} tactiques≥{tactics_thr}")); }
        if trig_vel { why.push(format!("vélocité {score_hot}≥{vel_thr}")); }
        let sev = risk_alert_severity(*score, *dt, score_thr, tactics_thr, *max_sev);
        let title = format!("Risque : {entity} ({etype}) — score {score}, {contrib} contributions, {dt} tactiques");
        let detail = format!("déclencheur: {}. tactiques MITRE: {}", why.join(", "), if tactics.is_empty() { "—" } else { tactics });
        let first_mitre = tactics.split(',').next().unwrap_or("").to_string();
        let rule_tag = format!("risk.{etype}.{entity}");
        // no-op si une alerte ouverte porte déjà la clé (INSERT OR IGNORE sur dedup UNIQUE) -> pas de renotif.
        let leve = conn.execute(
            "INSERT OR IGNORE INTO alert(ts,rule,severity,title,detail,dedup,mitre,basis) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![n, rule_tag, sev, title, detail, dedup, first_mitre, crate::fondement::Fondement::Regle.mot()],
        );
        juger("levée", leve);
        // rafraîchit l'affichage (ts/score/sévérité montent) SANS toucher `notified` -> pas de renotif.
        let rafraichi = conn.execute(
            "UPDATE alert SET opened_at=COALESCE(opened_at, ts), ts=?1, title=?2, severity=?3, detail=?4 WHERE dedup=?5 AND status IN ('new','ack')",
            params![n, title, sev, detail, dedup],
        );
        juger("rafraîchissement", rafraichi);
    }
    // Résolution : toute alerte risk OUVERTE dont l'entité ne franchit plus aucun seuil -> resolved + dedup
    // libéré (ré-arme un futur épisode). Miroir de la branche « retour sous le seuil » de run_due_rules.
    // `P10.31-s` — sauf une entité NON JUGÉE ce tick (ligne indécodable) ; et rien du tout si une clé est illisible.
    if cle_illisible.is_none() {
        let open: Vec<String> = {
            let mut st = match conn.prepare("SELECT dedup FROM alert WHERE dedup LIKE 'risk-%' AND status IN ('new','ack')") {
                Ok(s) => s,
                Err(e) => return crate::bilan_de_tick::tick_aveugle("incidents de risque (résolution)", &e),
            };
            let it = match st.query_map([], |r| r.get::<_, String>(0)) {
                Ok(x) => x,
                Err(e) => return crate::bilan_de_tick::tick_aveugle("incidents de risque (résolution)", &e),
            };
            let mut lues = Vec::new();
            for r in it {
                match r {
                    Ok(x) => lues.push(x),
                    Err(_) => abandonnees += 1, // une alerte ouverte dont la résolution n'a pas été jugée, comptée
                }
            }
            lues
        };
        for d in open {
            if !crossing.contains(&d) && !non_jugees.contains(&d) {
                let resolu = conn.execute(
                    "UPDATE alert SET status='resolved', dedup=NULL WHERE dedup=?1 AND status IN ('new','ack')",
                    params![d],
                );
                juger("résolution", resolu);
            }
        }
    }
    // L'AVEU, PAR ORDRE DE GRAVITÉ (témoin : `rnj_refus_et_cle_illisible_le_refus_d_abord`). Une écriture refusée d'abord (une alerte que le moteur a décidée n'est pas en
    // base), puis la résolution suspendue ; la phrase est construite ICI, pas par `tick_aveugle` dont le texte parle
    // d'une liste illisible.
    // Chaque aveu est une VALEUR (cause, phrase) présente seulement si sa perte a eu lieu : aucune branche
    // ici ne sépare un succès d'un échec, l'absence d'aveu EST l'absence de perte (`refusees == 0`, clé lue).
    // `P10.31-j` — chaque aveu est dit en deux parts : la phrase PUBLIÉE (servie à tout lecteur, de tout tenant), sans le
    // texte du moteur, et le détail du journal du démon, qui le porte (`aveu_du_moteur`, une ligne pour le tick).
    let au_journal = crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL;
    let aveu_refus = premier_refus.as_ref().map(|(quoi, e)| {
        let tete = format!(
            "incidents de risque : écriture refusée ({refusees} écriture(s) d'alerte de risque refusée(s) ; première \
             refusée : {quoi}"
        );
        (crate::bilan_de_tick::cause_sql(e), format!("{tete}, {au_journal})"), format!("{tete}, {e})"))
    });
    let aveu_cle = cle_illisible.as_ref().map(|(motif, e)| {
        let tete = format!("incidents de risque : {motif}, résolution des alertes de risque ouvertes SUSPENDUE ce tick");
        (crate::bilan_de_tick::cause_sql(e), format!("{tete} ({au_journal})"), format!("{tete} ({e})"))
    });
    let mut causes: Vec<&'static str> = Vec::new();
    let mut publies: Vec<String> = Vec::new();
    let mut journaux: Vec<String> = Vec::new();
    for (cause, publie, journal) in aveu_refus.into_iter().chain(aveu_cle) {
        causes.push(cause);
        publies.push(publie);
        journaux.push(journal);
    }
    match causes.first() {
        Some(&cause) => crate::bilan_de_tick::aveu_du_moteur(cause, publies.join(" ; "), &journaux.join(" ; ")),
        None => crate::mesure_environnement::Mesure::Lue(abandonnees),
    }
}

// ============================================================================================
// SURFACING — GET /api/risk/entities (top-risque, servi du rollup, ZÉRO scan event) + timeline par entité.
// viewer+ (donnée de posture, pas un secret) via route_min_role (GET -> Read).
// ============================================================================================

// =================================================================================================
// `P11.17-f` — LE CLASSEMENT DES ENTITÉS À RISQUE EST UNE COUPE DE RANG, ET IL LE DIT
//
// LA BORNE EST ICI DÉLIBÉRÉE, ET C'EST LA SEULE DES TROIS DE CE LOT. Les deux autres fenêtres de
// `P11.17-f` sont des TRONCATURES de récence : la borne y coupe un registre dans le temps, et ce qui
// tombe hors fenêtre n'est ni moins important ni plus vieux qu'une question posée. Ici l'ordre est
// `score DESC` : la coupe retient les entités LES PLUS À RISQUE, ce qui est exactement la question
// d'un panneau de triage. La borne n'est donc pas un défaut — mais elle était MUETTE, et un
// classement muet se lit comme un inventaire.
//
// CE QU'ELLE DOIT DIRE, ET POURQUOI CE N'EST PAS SEULEMENT UN TOTAL. La liste porte une pastille
// « seuil » dont le prédicat est une DISJONCTION : score cumulé, OU nombre de tactiques MITRE
// distinctes, OU vélocité. Une entité peut donc franchir un seuil par les tactiques ou par la
// vélocité tout en portant un score modeste — et se trouver SOUS le rang de coupe, invisible, alors
// qu'elle est précisément celle que le panneau existe pour montrer. Le total seul ne le dirait pas.
// La réponse porte donc AUSSI le nombre d'entités au-dessus d'un seuil, que la vue compare à celles
// qu'elle a reçues.
//
// CE QUE LA COUPE NE CACHE PAS, ET C'EST CE QUI REND LA BORNE TENABLE : le chemin d'ALERTE ne passe
// pas par cette route. `risk_incidents_eval` lit `risk_rollup` SANS borne et lève ses alertes sur la
// table entière ; la coupe de rang est une commodité de lecture, jamais un filtre de détection. Une
// entité hors du classement est toujours alertée si elle franchit un seuil.
//
// CE QUE LA CLÉ ET LES INDEX DE **CETTE** TABLE PERMETTENT — vérifiés plutôt que supposés :
//   * `risk_rollup` a pour clé primaire `(entity_type, entity, env_id)` et porte
//     `idx_risk_rollup_score(score DESC)` (migration v80) : le premier terme de l'ordre servi est
//     donc INDEXÉ, à la différence des deux autres routes de ce lot. Le second terme (`last_ts DESC`)
//     ne l'est pas, et n'ordonne qu'à score égal.
//   * LA TABLE NE GROSSIT PAS AVEC LE TEMPS, elle est RECONSTRUITE À BLANC à chaque tick de rollup
//     (`DELETE FROM risk_rollup` puis `INSERT ... SELECT` fenêtré) : sa taille est le nombre
//     d'entités ayant reçu du risque dans la fenêtre d'accumulation, pas un cumul historique. C'est
//     la seconde raison pour laquelle la borne est délibérée ici et une troncature ailleurs.
//   * UN CURSEUR N'A PAS DE SENS SUR UN CLASSEMENT RECONSTRUIT : la clé `(score, entity_type, entity,
//     env_id)` serait unique, mais la table entière est réécrite entre deux pages — un curseur y
//     paginerait à travers deux classements différents. Ce qui manquait n'était pas un parcours,
//     c'était la déclaration de la coupe.
// =================================================================================================

/// RANG DE COUPE du classement servi par `GET /api/risk/entities` — les `RISK_ENTITIES_WINDOW`
/// entités de plus haut score. Nommé plutôt qu'écrit dans l'énoncé : la vue le REÇOIT, et le test le
/// lit ici au lieu de le recopier.
pub(crate) const RISK_ENTITIES_WINDOW: i64 = 200;

/// LE SEUL écrit du prédicat « au-dessus d'un seuil ». Il décide la pastille d'une LIGNE et le compte
/// d'entités concernées de la RÉPONSE : l'écrire deux fois le laisserait diverger, et un compte qui
/// diverge de la pastille qu'il annonce est le défaut que ce lot ferme, reproduit un cran plus loin.
/// Un seuil à zéro est DÉSARMÉ (le score, lui, est toujours comparé — c'est le seuil de base).
pub(crate) fn risk_over_threshold(score: i64, distinct_tactics: i64, score_hot: i64, score_thr: i64, tactics_thr: i64, vel_thr: i64) -> bool {
    score >= score_thr || (tactics_thr > 0 && distinct_tactics >= tactics_thr) || (vel_thr > 0 && score_hot >= vel_thr)
}

/// LE SEUL fabricant du RECENSEMENT borné — UNE passe, TROIS chiffres. `LIMIT CAP+1` arrête le
/// balayage au plafond partagé : le nombre de lignes rendues donne le total (exact sous le plafond,
/// plafonné au-dessus), et le prédicat appliqué à chacune donne le compte au-dessus d'un seuil. Aucun
/// `WHERE` n'y écrit une seconde fois la règle de seuil.
///
/// `P11.20-h` — DEUX COLONNES DE PLUS (`entity_type`, `entity`), ET POURQUOI. Le 3e chiffre —
/// combien d'entités au-dessus du seuil sont des machines que l'exploitant a DÉCLARÉES hors du parc —
/// ne se compte pas sans savoir DE QUELLE entité chaque ligne parle. Le compter sur la seule fenêtre
/// SERVIE en ferait un plancher d'un autre plafond que `over_threshold_total`, donc deux chiffres non
/// comparables sur le même panneau. Les deux colonnes entrent dans le MÊME balayage déjà borné : rien
/// n'est scanné en plus, seule la projection s'élargit sur une table dont la cardinalité est celle des
/// entités À RISQUE (cf. l'en-tête du module), pas celle de `event`.
pub(crate) fn risk_rollup_recensement_sql() -> String {
    format!(
        "SELECT score,distinct_tactics,score_hot,entity_type,entity FROM risk_rollup LIMIT {}",
        crate::handlers::liste_bornee::borne_avec_ligne_excedentaire(PAGINATION_COUNT_CAP)
    )
}

/// `P11.20-h` — CE QUE L'EXPLOITANT A DÉCLARÉ DE CETTE ENTITÉ, ou `null`.
///
/// LE DÉFAUT MESURÉ (2026-09-03). Le classement de risque ne lisait RIEN de `host_settings` : une
/// machine DÉCOMMISSIONNÉE (déclarée `retire`) et un banc de test (déclaré `silence_attendu`)
/// arrivaient dans la liste et dans `over_threshold_total` exactement comme une machine de
/// production, sans un mot pour les distinguer. La console ne pouvait pas trancher, et le compte de
/// posture mélangeait le parc et ce qui n'en fait plus partie.
///
/// CE QUE LE PARTAGE D'ESPACE DE NOMS ÉCONOMISE. `host_settings.host`, `host_rollup.host`,
/// `token.host` et `risk_rollup.entity` (pour `entity_type='host'`) nomment tous la MÊME valeur —
/// `event.host`. Une déclaration posée pour la vue de flotte sert donc le risque SANS rien de neuf :
/// pas de table, pas de colonne (donc AUCUN franchissement de schéma), pas de seconde surface de
/// déclaration à tenir cohérente, pas d'API supplémentaire. Le geste se réduit à une jointure de
/// LECTURE et à deux champs publiés.
///
/// CE QU'ELLE NE FAIT PAS, ET C'EST DÉLIBÉRÉ. Elle n'EXCLUT rien : ni du classement, ni du compte
/// `over_threshold_total`, ni de l'alerte. Une machine retirée qui accumule du risque reste VISIBLE
/// et reste comptée — convertir un signal en extinction ferait taire une accusation, et le chemin de
/// DÉTECTION refuse déjà toute exclusion de ce genre, par écrit (cf. `rule_sql_masked`). Ce qui est
/// ajouté, c'est de quoi LIRE la liste : une marque par entité, et un compte à côté du total.
///
/// SEULES les entités `host` peuvent porter une marque : c'est le seul espace de noms partagé. Pour
/// `user`, `ip` ou tout autre type, la valeur est `null` — « personne n'a rien dit » et « ce type
/// n'est pas déclarable » se lisent tous deux comme l'absence de marque, et le panneau ne doit pas en
/// inventer une.
pub(crate) fn attente_de_lentite(
    marquages: &HashMap<String, crate::handlers::hotes_declares::MarquageHote>,
    entity_type: &str,
    entity: &str,
) -> Option<&'static str> {
    if entity_type != "host" {
        return None;
    }
    marquages.get(entity).and_then(|m| m.attente).map(|a| a.jeton())
}

/// `P11.20-h` — UNE ENTITÉ AU-DESSUS DU SEUIL EST-ELLE UNE MACHINE DÉCLARÉE HORS DU PARC ?
/// `Retire` SEUL : `silence_attendu` dit que la machine se TAIT normalement, pas qu'elle a quitté le
/// parc — elle peut parfaitement être attaquée, et son risque est celui d'une machine vivante.
pub(crate) fn entite_hors_parc(
    marquages: &HashMap<String, crate::handlers::hotes_declares::MarquageHote>,
    entity_type: &str,
    entity: &str,
) -> bool {
    attente_de_lentite(marquages, entity_type, entity) == Some(AttenteDeclaree::Retire.jeton())
}

/// LE SEUL fabricant du CLASSEMENT servi. Projection et ordre INCHANGÉS : ce correctif ajoute des
/// chiffres à côté de la liste, il ne touche pas à la liste.
pub(crate) fn risk_entities_window_sql() -> String {
    format!(
        "SELECT entity_type,entity,env_id,score,contrib,distinct_tactics,tactics,score_hot,contrib_hot,max_severity,first_ts,last_ts \
         FROM risk_rollup ORDER BY score DESC, last_ts DESC LIMIT {RISK_ENTITIES_WINDOW}"
    )
}

/// Classement + recensement borné des entités à risque. Fonction PURE sur `&Connection` et sur les
/// seuils -> testable sans `AppState` ni configuration de processus.
///
/// Rend `{entities, served, window, total, total_capped, over_threshold_total, thresholds}` — les cinq
/// premières clés viennent du fabricant partagé `handlers::liste_bornee` (`P11.22-f`), la sixième est
/// PROPRE à ce panneau et s'y ajoute. `served`
/// est le nombre de lignes RENDUES et `window` le rang de coupe : leur égalité dit à la vue que la
/// coupe MORD. `total`/`total_capped`/`over_threshold_total`/`over_threshold_hors_parc` valent `null`
/// — jamais `0` — quand le recensement n'a pas pu être lu, Y COMPRIS quand une SEULE de ses lignes
/// n'a pas pu l'être (`P10.7-f` rang 3) : « non recensé » et « aucune entité à risque » sont deux
/// faits différents, et sur un panneau de posture l'écart va dans le sens dangereux. Quand `total_capped`
/// est vrai, `over_threshold_total` est lui aussi un PLANCHER : il n'a été compté que sur les lignes
/// que le plafond a laissé lire.
pub(crate) fn risk_entities_page(conn: &Connection, score_thr: i64, tactics_thr: i64, vel_thr: i64) -> Value {
    use crate::handlers::liste_bornee as aveu;
    // `P11.20-h` — CE QUE L'EXPLOITANT A DÉCLARÉ DES MACHINES, lu UNE FOIS pour la page entière
    // (`host_settings` est de la taille du parc DÉCLARÉ, pas du parc). C'est la MÊME lecture que celle
    // de la vue de flotte et de la sonde de parc : un seul espace de noms (`event.host`), une seule
    // déclaration, deux consommateurs.
    let marquages = crate::handlers::hotes_declares::marquages_dhotes(conn);
    let entities = aveu::lire(conn, &risk_entities_window_sql(), |r| {
        let score: i64 = r.get(3)?;
        let dt: i64 = r.get(5)?;
        let score_hot: i64 = r.get(7)?;
        let etype: String = r.get(0)?;
        let ent: String = r.get(1)?;
        let attente = attente_de_lentite(&marquages, &etype, &ent);
        Ok(json!({
            "entity_type": etype,
            "entity": ent,
            "env_id": r.get::<_, String>(2)?,
            "score": score,
            "contrib": r.get::<_, i64>(4)?,
            "distinct_tactics": dt,
            "tactics": r.get::<_, String>(6)?,
            "score_hot": score_hot,
            "contrib_hot": r.get::<_, i64>(8)?,
            "max_severity": r.get::<_, i64>(9)?,
            "first_ts": r.get::<_, i64>(10)?,
            "last_ts": r.get::<_, i64>(11)?,
            "over_threshold": risk_over_threshold(score, dt, score_hot, score_thr, tactics_thr, vel_thr),
            // `P11.20-h` : le jeton STABLE de la déclaration d'hôte, ou `null` — jamais une valeur
            // inventée pour un type d'entité qui n'a pas d'espace de déclaration.
            "attente": attente
        }))
    });
    // RECENSEMENT BORNÉ : une passe plafonnée rend le total ET le compte au-dessus d'un seuil, par le
    // MÊME prédicat que les lignes. Une lecture qui ÉCHOUE rend `null`, jamais un zéro rassurant.
    //
    // `P10.7-f` (rang 3) — LE PARCOURS EST SOLDÉ EN BLOC AVANT D'ÊTRE COMPTÉ, et c'est la seule raison
    // pour laquelle les trois nombres ci-dessous méritent d'être lus. Il s'écrivait
    // `.map(|rows| { … for … in rows.flatten() … })` : le `.ok()` du bas couvrait l'échec de la
    // PRÉPARATION et celui de l'EXÉCUTION — les deux seulement —, tandis qu'une ligne dont le MAPPEUR
    // échoue, la troisième façon d'échouer — un blob dans `entity_type`/`entity`,
    // une colonne qu'une migration vient d'ajouter, un cache de schéma de pool périmé — était avalée
    // en silence et faisait sortir `total`, `over_threshold_total` et `over_threshold_hors_parc` PLUS
    // PETITS, servis comme des faits sur un panneau de posture. Un compte dont une ligne n'a pas pu
    // être lue est « non établi », jamais un entier plus petit : le solde en bloc fait retomber les
    // trois sur la branche `None`, donc sur `TotalBorne::sans_lecture()` et deux `null` — la règle que
    // `liste_bornee` écrit pour lui-même (« jamais `(0, false)` », `liste_bornee.rs`, `en_json`).
    let recense: Option<(i64, i64, i64)> = conn
        .prepare(&risk_rollup_recensement_sql())
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .map(|lignes| {
            let mut n = 0i64;
            let mut au_dessus = 0i64;
            let mut hors_parc = 0i64;
            for (score, dt, hot, etype, ent) in lignes {
                n += 1;
                if risk_over_threshold(score, dt, hot, score_thr, tactics_thr, vel_thr) {
                    au_dessus += 1;
                    // `P11.20-h` : le MÊME prédicat de seuil, un cran plus loin — jamais un
                    // second `WHERE` qui réécrirait la règle.
                    if entite_hors_parc(&marquages, &etype, &ent) {
                        hors_parc += 1;
                    }
                }
            }
            (n, au_dessus, hors_parc)
        })
        .ok();
    let (total, over_threshold_total, over_threshold_hors_parc) = match recense {
        Some((n, au_dessus, hors_parc)) => (
            aveu::TotalBorne::depuis_un_recensement_borne(n, PAGINATION_COUNT_CAP),
            json!(au_dessus.min(PAGINATION_COUNT_CAP)),
            json!(hors_parc.min(PAGINATION_COUNT_CAP)),
        ),
        None => (aveu::TotalBorne::sans_lecture(), Value::Null, Value::Null),
    };
    let mut sortie = aveu::corps("entities", entities, RISK_ENTITIES_WINDOW, total);
    // PROPRE À CE PANNEAU, donc posé ICI et non dans le fabricant : la pastille de seuil est une
    // DISJONCTION que l'ordre par score ignore, et c'est ce compte-là qui la rend lisible.
    sortie["over_threshold_total"] = over_threshold_total;
    // `P11.20-h` — LE COMPTE QUI SE LIT À CÔTÉ DU TOTAL, JAMAIS À SA PLACE. Combien des entités
    // au-dessus du seuil sont des MACHINES QUE L'EXPLOITANT A DÉCLARÉES HORS DU PARC. Compté sur le
    // MÊME balayage borné que `over_threshold_total`, donc lisible avec lui ; `null` — jamais `0` —
    // quand le recensement n'a pas pu être lu, parce que sur un panneau de posture « non recensé »
    // et « aucune » vont dans des sens opposés.
    sortie["over_threshold_hors_parc"] = over_threshold_hors_parc;
    sortie
}

/// GET /api/risk/entities — entités les plus à risque (score cumulé, contributions, tactiques distinctes,
/// vélocité), SERVIES DEPUIS `risk_rollup` (aucun scan de `event`). Renvoie aussi les seuils courants pour
/// que l'UI marque les entités over-threshold. Mode 0 : rollup vide -> `entities:[]`.
pub(crate) async fn risk_entities(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    let conf = load_config();
    let score_thr = risk_score_threshold(&conf);
    let tactics_thr = risk_tactics_threshold(&conf);
    let vel_thr = risk_velocity_threshold(&conf);
    let window = risk_window_s(&conf);
    crate::req_conn!(st, au, conn);
    let mut page = risk_entities_page(&conn, score_thr, tactics_thr, vel_thr);
    page["thresholds"] = json!({ "score": score_thr, "distinct_tactics": tactics_thr, "velocity": vel_thr, "window_s": window });
    Json(page)
}

/// GET /api/risk/entity/{etype}/{entity} — SYNTHÈSE (rollup) + TIMELINE horaire + contributions récentes d'UNE
/// entité. La timeline/les contributions lisent la PETITE table `risk_event` INDEXÉE par (entity_type,entity)
/// -> lookup ciblé, PAS un scan de `event`. viewer+.
/// Borne des contributions d'une entité à risque (`P11.22-g`) : nommée, rendue, lue avec sa ligne excédentaire.
pub(crate) const RISK_ENTITY_CONTRIBUTIONS_WINDOW: i64 = 200;
pub(crate) async fn risk_entity_timeline(
    State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path((etype, entity)): Path<(String, String)>,
) -> Json<Value> {
    let conf = load_config();
    let from = now() - risk_window_s(&conf);
    crate::req_conn!(st, au, conn);
    // `P10.20-b` (rang 2) — LE ROLLUP DE RISQUE EST LU, OU IL EST DIT NON LU. Avant : `.ok()`, donc
    // `summary: null` — et sur CE panneau, `summary` absent se lit « cette entité n'a aucun risque cumulé »,
    // c'est-à-dire l'affirmation exactement inverse de ce qu'une lecture ratée permet de dire. La ligne de
    // temps et les contributions, juste dessous, avouent déjà les leurs (`P10.7-g` lot 107,
    // `timeline_error` / `contributions_error`) : la synthèse était la dernière des trois à se taire, et
    // c'est la seule qui porte le SCORE. `Ok(None)` reste une absence ÉTABLIE (aucune ligne de rollup pour
    // cette entité), servie `null` sans un mot — le cas nominal d'une entité jamais vue.
    let synthese = conn
        .query_row(
            "SELECT score,contrib,distinct_tactics,tactics,score_hot,contrib_hot,max_severity,first_ts,last_ts \
             FROM risk_rollup WHERE entity_type=?1 AND entity=?2",
            params![etype, entity],
            |r| {
                Ok(json!({
                    "score": r.get::<_, i64>(0)?, "contrib": r.get::<_, i64>(1)?,
                    "distinct_tactics": r.get::<_, i64>(2)?, "tactics": r.get::<_, String>(3)?,
                    "score_hot": r.get::<_, i64>(4)?, "contrib_hot": r.get::<_, i64>(5)?,
                    "max_severity": r.get::<_, i64>(6)?, "first_ts": r.get::<_, i64>(7)?, "last_ts": r.get::<_, i64>(8)?
                }))
            },
        )
        .optional();
    let (summary, summary_error) = match synthese {
        Ok(v) => (v, None),
        Err(e) => {
            // `P10.29-l` (vague BE) — `e` est la cause laissée au journal (phrase fixe), plus le texte du moteur ; la ligne
            // `[rba] WARN` ne nomme ni l'entité ni son type (un nom d'entité peut être un compte).
            let e = crate::handlers::actions::laisser_la_cause_au_journal("rba", "synthèse de risque NON LUE", &au.tenant, &e);
            (None, Some(format!("synthèse de risque NON LUE : {e} — ce n'est PAS « aucun risque cumulé » pour cette entité")))
        }
    };
    // `P10.7-g` (lot 107) — timeline et contributions lues EN BLOC : une lecture ratée n'est plus une liste
    // vide muette, elle est rendue `null` avec sa cause (`timeline_error` / `contributions_error`). `P10.29-l` (vague BE) :
    // cette cause est la phrase fixe `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`, le texte du moteur part à la ligne `[rba] WARN`.
    let timeline_lue: rusqlite::Result<Vec<Value>> = conn
        .prepare(
            "SELECT (ts/3600)*3600 AS bucket, SUM(risk_score), COUNT(*) FROM risk_event \
             WHERE entity_type=?1 AND entity=?2 AND ts>=?3 GROUP BY bucket ORDER BY bucket",
        )
        .and_then(|mut s| {
            s.query_map(params![etype, entity, from], |r| Ok(json!({ "ts": r.get::<_, i64>(0)?, "score": r.get::<_, i64>(1)?, "contrib": r.get::<_, i64>(2)? })))?
                .collect::<rusqlite::Result<Vec<_>>>()
        });
    // `P11.22-g` — la ligne de temps des contributions est lue avec sa ligne excédentaire et posée par la seconde
    // porte du fabricant : `contributions_served`, `contributions_window`, `contributions_truncated`.
    let contributions_lues: rusqlite::Result<Vec<Value>> = conn
        .prepare(
            "SELECT ts,risk_score,source,rule_id,reason,mitre,severity FROM risk_event \
             WHERE entity_type=?1 AND entity=?2 ORDER BY ts DESC LIMIT ?3",
        )
        .and_then(|mut s| {
            s.query_map(params![etype, entity, crate::handlers::liste_bornee::borne_avec_ligne_excedentaire(RISK_ENTITY_CONTRIBUTIONS_WINDOW)], |r| {
                Ok(json!({
                    "ts": r.get::<_, i64>(0)?, "risk_score": r.get::<_, i64>(1)?, "source": r.get::<_, String>(2)?,
                    "rule_id": r.get::<_, Option<i64>>(3)?, "reason": r.get::<_, String>(4)?,
                    "mitre": r.get::<_, String>(5)?, "severity": r.get::<_, i64>(6)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
    let (timeline, timeline_error) = match timeline_lue {
        Ok(v) => (Value::Array(v), None),
        Err(e) => {
            let e = crate::handlers::actions::laisser_la_cause_au_journal("rba", "ligne de temps du risque NON LUE", &au.tenant, &e);
            (Value::Null, Some(format!("ligne de temps du risque NON LUE : {e}")))
        }
    };
    let mut corps = json!({ "entity_type": etype, "entity": entity, "summary": summary, "timeline": timeline, "contributions": [] });
    if let Some(obj) = corps.as_object_mut() {
        // `P10.20-b` (rang 2) — MÊME FORME QUE SES DEUX VOISINES : la cause NOMMÉE à côté de la valeur
        // `null`, et le drapeau partagé `lecture_non_faite` que ce corps porte déjà.
        if let Some(cause) = summary_error {
            obj.insert("summary_error".into(), json!(cause));
            obj.insert("lecture_non_faite".into(), json!(true));
        }
        if let Some(cause) = timeline_error {
            obj.insert("timeline_error".into(), json!(cause));
            obj.insert("lecture_non_faite".into(), json!(true));
        }
        match contributions_lues {
            Ok(v) => crate::handlers::liste_bornee::poser_la_sous_liste(obj, "contributions", v, RISK_ENTITY_CONTRIBUTIONS_WINDOW as usize),
            Err(e) => {
                // Contributions NON LUES : `null` avec sa cause, jamais une sous-liste vide qui se lit « aucune ».
                obj.insert("contributions".into(), Value::Null);
                let e = crate::handlers::actions::laisser_la_cause_au_journal("rba", "contributions du risque NON LUES", &au.tenant, &e);
                obj.insert("contributions_error".into(), json!(format!("contributions du risque NON LUES : {e}")));
                obj.insert("lecture_non_faite".into(), json!(true));
            }
        }
    }
    Json(corps)
}

/// Insère UNE contribution de risque. Renvoie true si une ligne a été écrite (déjà posée ou refusée : false).
/// `P10.20-b` (vague AS) — AIDE DES TÉMOINS SEULEMENT : son dernier appelant de production (`ti_risk_contribution`) lit
/// désormais l'issue de `risk_event_contribuer`, qui distingue « déjà posée » de « refusée » ; ce booléen les confond.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn risk_event_insert(
    conn: &Connection, ts: i64, entity_type: &str, entity: &str, score: i64, source: &str,
    rule_id: Option<i64>, reason: &str, mitre: &str, severity: i64, env_id: &str, dedup: Option<&str>,
) -> bool {
    matches!(
        risk_event_contribuer(conn, ts, entity_type, entity, score, source, rule_id, reason, mitre, severity, env_id, dedup),
        IssueDeLaContribution::Ecrite
    )
}
