//! server::boucles_de_fond — LE LANCEMENT DES BOUCLES DE SERVICE et les boucles elles-mêmes : ingest,
//! ordonnanceur des règles de détection, maintenance du ban natif, ticks connecteurs et destinations,
//! rétention, rapports programmés, rafraîchissement des rôles personnalisés, rollups et
//! rafraîchissement des panneaux. Chacune est un thread DÉDIÉ — un puits réseau lent ne retarde jamais
//! l'ingest local — et itère PAR TENANT (mode 0 = une seule itération sur la base primaire). L'ordre de
//! création des threads, les cadences et les clones AU SITE D'APPEL sont l'invariant de ce fichier.
//! `spawn_background_jobs` lance aussi, dans le même ordre qu'avant, l'ordonnanceur de sauvegarde
//! (`sauvegarde_planifiee`) et les travaux sur la base primaire (`travaux_sur_la_base`).
//! Sous-module de `server` (cf. `server/mod.rs`) ; `spawn_background_jobs` est `pub(super)`, appelé par
//! `run()` dans la façade.
use super::*;

/// Lance toutes les boucles de fond (ingest, ordonnanceur de règles, connecteurs, destinations,
/// rétention, rapports, rollups, refresh panneaux, ANALYZE/index en fond) + applique les toggles mis
/// en cache au boot (FTS/engagement/exclusions). MÊME ordre, MÊME cadence qu'avant.
pub(super) fn spawn_background_jobs(conf: HashMap<String, String>, spool: String, db_path: String, db: Arc<Mutex<Connection>>, tenants: TenantDbManager, refresh_sem: Arc<tokio::sync::Semaphore>, bound: Arc<std::sync::atomic::AtomicBool>) {
    {
        // ROUTING PER-TENANT de l'ingest (R8) : le manager résout la base cible PAR fichier spool (tenant
        // encodé dans le nom). Mode 0 -> toujours (st.db, st.db_path) = comportement identique.
        spawn_ingest_loop(tenants.clone(), spool.clone());
    }

    // planificateur des règles de détection (P4) — #2a-2c : PAR TENANT (mode 0 = 1 itération `default`=st.db).
    {
        spawn_rule_scheduler(tenants.clone());
    }

    // BAN NATIF PLUME (chantier ② Phase 1) — maintenance du store live `net_ban` : charge le cache AU DÉMARRAGE
    // (les bans persistés survivent au reboot) puis, périodiquement, (a) purge les lignes EXPIRÉES et (b) recharge
    // le cache (capte les écritures HORS-PROCESS du responder root). Mode 0 : table vide -> cache vide -> guard
    // passthrough, travail négligeable (tick 15 s sur une table minuscule).
    {
        spawn_netban_maintenance(db.clone());
    }

    // #3a — TICK CONNECTEURS : PAR TENANT (mode 0 = 1 itération default=st.db). INERTE si table `connector`
    // vide (état prod actuel) : run_due_connectors sélectionne les connecteurs DUS -> 0 ligne -> no-op strict
    // (aucun réseau, aucune écriture). Thread DÉDIÉ (séparé de l'ingest et des règles) -> un pull réseau lent
    // (10 s) ne retarde jamais l'ingest local ni les rollups. Séquentiel par tenant (for_each_active_tenant,
    // budget 2 Go). FAIL-SAFE : un connecteur cassé log dans connector.last_error et n'arrête pas les autres.
    {
        spawn_connector_tick(tenants.clone());
    }

    // #50 — TICK FORWARDER (OUTPUTS/DESTINATIONS) : PAR TENANT (mode 0 = 1 itération default=st.db). INERTE si
    // table `destination` vide (état prod actuel) : run_due_destinations sélectionne les destinations DUES ->
    // 0 ligne -> no-op strict (aucun réseau, aucune écriture, ZÉRO coût sur l'ingest). Thread DÉDIÉ (séparé de
    // l'ingest, des règles ET des connecteurs) -> un sink lent/mort (envoi réseau borné 10 s, lot borné) ne
    // retarde JAMAIS l'ingest local ni les autres tenants. Séquentiel par tenant (budget 2 Go). FAIL-SAFE :
    // une destination cassée log dans destination.last_error (watermark gelé, rejouable) sans arrêter les autres.
    {
        spawn_destination_tick(tenants.clone());
    }

    // rétention + purge + ledger (horaire). #2a-2c : PAR TENANT — chaque
    // NB (constat VÉRIFIÉ le 31/07) : ce commentaire annonçait un « filet » — que `retention_run` rappelait
    // `rollup_events`. C'est FAUX depuis #23 F3, qui a RETIRÉ ce re-run du plus long verrou writer parce que
    // la boucle dédiée (`spawn_rollup_loop`, ~120 s) l'appelle déjà à une cadence bien plus fine (cf.
    // `rollups.rs`, « les re-runs rollup_events / materialize_banned_ip / rollup_risk sont RETIRÉS »). Un
    // commentaire qui promet un filet inexistant est pire qu'aucun : il ferme la question qu'il faudrait poser.
    // tenant lit SES settings de rétention (#1b) depuis SA base (mode 0 = 1 itération `default`=st.db).
    {
        spawn_retention_loop(tenants.clone());
    }

    // #60 — TICK SCHEDULED REPORTS : PAR TENANT (mode 0 = 1 itération default=st.db). INERTE si table
    // `scheduled_report` vide : run_due_reports sélectionne 0 ligne -> no-op strict (aucun réseau, aucune
    // écriture). Thread DÉDIÉ (séparé de l'ingest/règles/connecteurs/destinations) -> un notifier lent/mort ne
    // retarde jamais l'ingest ni les autres tenants. Séquentiel par tenant. FAIL-SAFE : chaque rapport isolé
    // (catch_unwind + last_error). Le résultat est MASQUÉ #45 par le run_as du rapport (jamais par un rôle
    // supérieur). Granularité 30 s (le due se calcule sur interval_s du rapport).
    {
        spawn_report_tick(tenants.clone());
    }

    // #59 — RAFRAÎCHISSEMENT PÉRIODIQUE du cache de rôles COMPOSABLES (control-plane). Le cache
    // process (CUSTOM_ROLES) est chargé au boot + sur mutation LOCALE ; sur un déploiement MULTI-RÉPLICA, une
    // mutation faite sur une AUTRE réplica ne serait vue qu'au prochain boot -> fenêtre de staleness (un rôle
    // custom PLUS permissif honoré trop longtemps). Ce ticker borne la fenêtre à ~45 s (même pattern que le
    // scheduler de rétention). Mode 0 (control=None) -> thread INERTE (jamais de reload -> cache VIDE ->
    // tous les chemins RBAC byte-identiques). Cheap (un SELECT sur une petite table control-plane).
    {
        spawn_custom_roles_refresh(tenants.clone());
    }
    // rollup d'events FRÉQUENT -> faible latence sur « Vue d'ensemble (rapide) » + agrégats GROUP-BY plus
    // frais (SOC) : ré-agrège l'heure en cours + la précédente (incrémental/borné, JAMAIS de full-scan).
    // CHANGEMENT 2b : intervalle PLUME_ROLLUP_INTERVAL_S (défaut 120s, au lieu de 300s) pour des agrégats
    // plus frais sur un SOC. Séparé de la rétention horaire (qui purge + signe le ledger).
    {
        // #2a-2c : rollup + banlist + pré-chauffage panneaux PAR TENANT (mode 0 = 1 itération `default`=st.db).
        // intervalles/seuils lus depuis conf AU SITE D'APPEL (jamais de load_config dans le helper) et
        // passes par valeur ; warm_freshness = control-plane present (mode 1). Byte-identique.
        let rollup_interval: u64 = cfg(&conf, "PLUME_ROLLUP_INTERVAL_S", "120").parse().unwrap_or(120).max(1);
        let disk_warn_pct: u8 = cfg(&conf, "PLUME_DISK_WARN_PCT", "80").parse().unwrap_or(80);
        spawn_rollup_loop(tenants.clone(), rollup_interval, disk_warn_pct, tenants.control.is_some());
    }
    // PHASE 3b — boucle de refresh des panneaux DÉDIÉE (courte), DÉCORRÉLÉE du tick rollup : maintient
    // le cache SWR frais (computed_at avance) à intervalle PLUME_PANEL_REFRESH_S. CHANGEMENT 2a : défaut
    // 10s (au lieu de 20s) -> tuiles SOC quasi temps-réel. Bornée par refresh_sem.try_acquire (CHANGEMENT
    // 1 : sémaphore SÉPARÉ) -> ne prend AUCUN permit query_sem, ne bloque/affame jamais l'interactif.
    {
        // #2a-2c : boucle de refresh des panneaux DÉDIÉE, PAR TENANT (mode 0 = 1 itération `default`=st.db).
        let refresh_s: u64 = cfg(&conf, "PLUME_PANEL_REFRESH_S", "10").parse().unwrap_or(10).max(1);
        spawn_panel_refresh_loop(tenants.clone(), refresh_sem.clone(), refresh_s);
    }
    // OPS NATIVE #1 — SCHEDULER DE BACKUP IN-DAEMON (host-natif, Docker ET k3s : `deploy/k3s.yaml` pose
    // `PLUME_BACKUP_INTERVAL` dans son unique conteneur, il n'y a plus de sidecar shell). GATÉ sur
    // PLUME_BACKUP_INTERVAL (secondes ; 0/absent = DÉSACTIVÉ -> AUCUN thread spawné -> comportement
    // byte-identique). Sur host/Docker : monte un volume, pose la var -> self-backup. Chaque cycle qui publie
    // une archive émet les signaux SOC de posture qu'elle implique : sans destinataire d'escrow, la posture
    // symétrique (P8.25-a) ; exercice de restauration dû, l'exercice (P8.26-a).
    {
        annoncer_bascule_sauvegarde(&conf);
        spawn_backup_scheduler(conf.clone(), db_path.clone());
    }
    // OPS NATIVE #2 — AUTO-VACUUM INCRÉMENTAL IN-DAEMON (best-effort, NON-BLOQUANT). GATÉ sur
    // PLUME_AUTOVACUUM_INTERVAL (0/absent = DÉSACTIVÉ -> AUCUN thread -> byte-identique). INOPÉRANT (warn
    // honnête, jamais de VACUUM plein bloquant) si la base n'est pas en auto_vacuum=INCREMENTAL.
    {
        spawn_autovacuum_loop(conf.clone(), db.clone());
    }
    // P10.9-a — L'OBSERVATOIRE D'USAGE DES INDEX. Réglé ICI, depuis la configuration RÉSOLUE, et non
    // par une lecture d'environnement nue : sinon la clé écrite dans le fichier de configuration d'un
    // déploiement host-natif n'aurait aucun effet. `PLUME_INDEX_USAGE_SAMPLE_N=0` (défaut) -> aucun
    // plan lu, aucune série publiée, `/metrics` inchangé octet pour octet.
    {
        index_usage::configurer(&conf);
    }
    // LA SÉRIE DU BUDGET (P10.2-a suite) — la ventilation par poste, ÉCRITE DANS LE TEMPS au lieu
    // d'être relevée à la main. Tick lent (défaut horaire = la résolution de `metric_rollup`), parcours
    // `dbstat` sur le POOL DE LECTURE (jamais le mutex writer), publication dans `metric` -> lue par la
    // commande SOQL `metric`, qui UNIONNE `metric` et `metric_rollup` (90 j). Coût MESURÉ sur une base
    // réelle le 2026-08-09 : une vingtaine de secondes par Gio parcouru, soit moins de 1 % d'un cœur au
    // tick horaire sur une base de l'ordre du Gio, et borné à
    // 5 % par `prochain_sommeil` si la base grossit. `PLUME_VENTILATION_INTERVAL_S=0` -> aucun thread.
    {
        ventilation_serie::spawn_boucle(conf.clone(), db_path.clone(), db.clone(), bound.clone());
    }
    // #32 : ANALYZE COMPLET en TÂCHE DE FOND (jamais dans migrate()) -> boot non bloquant.
    // Le boot est désormais STRUCTURELLEMENT : migrate -> bind :7000 -> (fond) ANALYZE. On n'attend plus
    // un sleep « au jugé » (course : si le bind traînait, le ANALYZE fenêtrait quand même) : on ATTEND le
    // drapeau `bound` posé juste après que le listener écoute, PUIS une courte grâce (liveness passée), PUIS
    // le ANALYZE complet une seule fois (gardé par meta 'analyze_full_done'). Le ANALYZE prend le lock
    // writer (~3 min) mais les LECTURES sont servies par le pool read-only (query_exec) -> jamais bloquées ;
    // seules les écritures (ingest) attendent, et le spool les tamponne. Sur base déjà analysée : no-op.
    {
        spawn_analyze_full(db.clone(), bound.clone());
    }

    // PHASE 1 — toggle mis en cache AU BOOT (atomic lu sur le chemin chaud de compilation/recherche
    // sans load_config()). Défaut PRUDENT : FTS-fields OFF. cfg() couvre PLUME_* (canonical).
    FTS_FIELDS_ON.store(cfg(&conf, "PLUME_FTS_FIELDS", "0") == "1", std::sync::atomic::Ordering::Relaxed);
    // v75 — MODE ENGAGEMENT (pentest natif) : drapeau mis en cache AU BOOT (lu sur le chemin chaud ingest/ban
    // sans load_config). Défaut OFF -> tout le sous-système engagement INERTE (byte-identique).
    set_engagement_mode(engagement_enabled_in(&conf));
    // DEBRUITAGE self/opérateur — clauses d'exclusion (`__OPERATOR_EXCL__` / `__SELF_EXCL__`) compilées et
    // MISES EN CACHE AU BOOT (lues sur le chemin chaud de compilation sans load_config). Chantier
    // whitelists→webui : la valeur résout DÉSORMAIS un override `setting` éditable+audité (repli BYTE-IDENTIQUE
    // sur l'env quand aucun override) ; refresh depuis la base principale au boot. Configurable
    // PLUME_OPERATOR_IPS / PLUME_SELF_HOSTS + override setting excl_operator_ips / excl_self_hosts ; vide -> no-op.
    {
        {
            let conn = db.lock();
            excl_clauses_refresh(&conn, &conf);
        }
        let g = excl_clauses_cell().read();
        eprintln!(
            "[exclusion] self/opérateur — op(src_ip)=[{}] self(vhost)=[{}] (PLUME_OPERATOR_IPS / PLUME_SELF_HOSTS, override setting {EXCL_OP_SETTING}/{EXCL_SELF_SETTING})",
            g.op_sql, g.self_sql
        );
    }
    // CREATE des index expression (un par entrée d'EXPR_INDEX_FIELDS) EN FOND après le bind (jamais synchrone : un CREATE
    // INDEX sur 1,24M lignes bloquerait le bind -> liveness k8s -> CrashLoopBackOff). 1 index à la fois,
    // lock writer borné par index. No-op si PLUME_EXPRINDEX!=1 (le DROP est synchrone au boot) ou si
    // déjà créés. Réconcilie réellement le toggle ON à chaque boot (idempotent, IF NOT EXISTS).
    {
        spawn_reconcile_expr_indexes(db.clone());
    }

    // (v47) CREATE de l'index manquant idx_event_category EN FOND après le bind (jamais
    // synchrone : CREATE INDEX sur 2,39M lignes chiffrées bloquerait le bind). One-shot, idempotent.
    {
        spawn_ensure_event_category_index(db.clone());
    }

    // v110 (ALLÈGEMENT INDEX HOT — P5) — DROP EN FOND après le bind des index REDONDANTS idx_event_sev
    // (préfixe de idx_event_sev_srcip) et idx_event_src (préfixe de idx_event_src_ts) sur la base LIVE.
    // REMPLACE l'ancien spawn_ensure_event_source_index (CHANGE 4 v103) qui CRÉAIT idx_event_src, rendu
    // obsolète par le composite (source, ts) de v108. DROP INDEX = cheap (ne déchiffre pas la table) -> sûr en
    // fond. Gardé (source-seul droppé seulement quand idx_event_src_ts présent) -> zéro fenêtre de scan.
    {
        spawn_drop_redundant_event_indexes(db.clone());
    }

    // P10.2-d (ALLÈGEMENT INDEX, SUITE) — DROP EN FOND après le bind des NEUF index redondants que le schéma
    // migré posait encore, sur la base LIVE qui les porte déjà (les `CREATE INDEX` ont été retirés de
    // migrate.rs -> une base neuve ne les crée plus). Huit sont subsumés par l'AUTO-INDEX d'une contrainte
    // UNIQUE/PRIMARY KEY (présent par construction avec la table) -> DROP inconditionnel ; le neuvième
    // (idx_alert_mitre) est subsumé par un index EXPLICITE (idx_alert_mitre_ts, v72) -> DROP gardé par sa
    // présence confirmée, zéro fenêtre sans index de tête sur `mitre`. Même doctrine que v110 : DROP INDEX ne
    // déchiffre pas la table -> sûr en fond (un CREATE ne le serait pas).
    {
        spawn_drop_prefix_subsumed_indexes(db.clone());
    }

    // P6.8-b — DROP EN FOND après le bind des index `idx_ev_auto_*` ORPHELINS du mécanisme d'auto-index
    // adaptatif RETIRÉ. Son mainteneur était le SEUL code qui savait les dropper ; sans ceci ils seraient
    // des orphelins permanents (coût disque + un insert btree par ligne ingérée, que plus personne ne peut
    // retirer). La liste est DEMANDÉE à sqlite_master, jamais écrite en dur. En fond et NON en migration :
    // un bump de schéma rendrait la base illisible par le binaire précédent -> le rollback automatique de
    // la porte de déploiement deviendrait un cul-de-sac. Même doctrine que v110/P10.2-d.
    {
        spawn_drop_orphan_auto_field_indexes(db.clone());
    }

    // v108 (PERF recherche raw haut-volume) — CREATE de l'index COMPOSITE idx_event_src_ts(source,ts) EN FOND
    // après le bind (jamais synchrone : CREATE INDEX sur des millions de lignes chiffrées bloquerait le bind).
    // schema.sql le déclare (bases neuves) mais aucune migration ne le crée -> la base live en manque. Une fois
    // créé, `search source=X earliest=-Nd` range-prune ts (COUNT pagination index-only borné + page bornée) au
    // lieu de déchiffrer toute la table grasse. One-shot, idempotent (IF NOT EXISTS + court-circuit, même nom).
    {
        spawn_ensure_event_src_ts_index(db.clone());
    }

    // P3.7-a (PERF INGEST) — CREATE de l'index PARTIEL idx_event_health_beat(source,ts) WHERE
    // category='health' EN FOND après le bind (même doctrine anti-crashloop). Sans lui, les 8 sondes
    // dead-man's-switch de COLLECTORS remontent la plage de leur source ligne par ligne, sous le verrou
    // d'écriture, toutes les 20 s — coût mesuré `5 x (lignes depuis le dernier battement)`, donc O(N)
    // exactement quand le collecteur surveillé est mort. One-shot, idempotent (IF NOT EXISTS + court-circuit).
    {
        spawn_ensure_event_health_beat_index(db.clone());
    }

    // ANTI FULL-SCAN (rollup_hosts sur metric/snapshot) — CREATE des index ts-leading idx_metric_ts/idx_snapshot_ts
    // EN FOND après le bind (jamais synchrone : CREATE INDEX sur ~2M lignes metric chiffrées bloquerait le bind).
    // Une fois créés, rollup_hosts range-prune la fenêtre chaude/définitive (plus de full-scan+déchiffrement sous
    // le lock writer -> plus de famine ingest) et pipeline_is_fresh fait un MAX(ts) indexé O(1). One-shot, idempotent.
    {
        spawn_ensure_host_rollup_scan_indexes(db.clone());
    }

    // PHASE 1 — BACKFILL de event_fields_fts pour l'historique (1,24M lignes) EN FOND après bind.
    // No-op si PLUME_FTS_FIELDS!=1 ou backfill désactivé. Reprenable par watermark, gardé par meta.
    {
        spawn_fts_backfill(db.clone());
    }

    // #23 — PRÉ-CHAUFFAGE au boot (cold-read fix) : le 1er /api/integrations (~12 s FROID) / /api/overview
    // payait tout le déchiffrement SQLCipher à froid. On exécute UNE fois, APRÈS le bind + la liveness, un petit
    // lot BORNÉ de lectures (intégrations + fraîcheur + qq agrégats overview) sur le READ POOL pour peupler le
    // cache de pages 64 Mio AVANT le 1er clic (et remplir les caches SWR). Best-effort, jamais bloquant.
    {
        spawn_boot_prewarm(conf.clone(), db_path.clone(), bound.clone());
    }
}

// ---------- jobs de fond (refactor split #8) ----------
// Chaque std::thread::spawn de spawn_background_jobs() extrait en un helper spawn_<job>(...) prenant ses
// clones/valeurs PAR VALEUR. INVARIANT : ordre de creation des threads inchange, clone AU SITE D'APPEL
// (jamais dans le helper), intervalles/flags passes en parametres (aucun load_config re-lu), atomics de
// tick conserves DANS les closures, et les statements de boot synchrones (toggles/excl_clauses)
// restent inline dans spawn_background_jobs a leur place exacte.
fn spawn_ingest_loop(mgr: TenantDbManager, spool: String) {
        std::thread::spawn(move || {
            // ING-4 : balayage de démarrage des `.tmp` spool ORPHELINS (récepteur push crashé AVANT le rename ;
            // `ingest_once` les ignore -> fuite permanente sans ce sweep). Âge-gardé (épargne un POST en vol).
            let balayage = sweep_orphan_ingest_tmps(&spool, Duration::from_secs(INGEST_TMP_ORPHAN_MAX_AGE_SECS));
            let phrase = balayage.phrase("[ingest] .tmp spool au démarrage");
            if !phrase.is_empty() { eprintln!("{phrase}"); }
            loop {
                // P4.1-r — le passage rend son bilan (spool illisible, fichiers abandonnés) et la boucle le
                // PUBLIE : un spool qu'on ne sait plus énumérer n'est plus une boucle qui « tourne ».
                let mut bilan = crate::bilan_de_tick::BilanDuPlanificateur::default();
                bilan.absorber(ingest_once(&mgr, &spool));
                crate::bilan_de_tick::publier(crate::bilan_de_tick::BOUCLE_INGEST, bilan.mesure());
                std::thread::sleep(Duration::from_secs(5));
            }
        });
}

/// `P10.20-b` — UN TOUR DE BOUCLE DE FOND SUR TOUS LES TENANTS, ET SON BILAN PUBLIÉ : le bilan de chaque corps, PLUS
/// celui du parcours lui-même. Une liste des tenants actifs non lue n'appelle aucun corps : sans l'aveu du parcours, le
/// bilan publié valait `Lue(0)` — « tout ce qui était dû a été évalué » — et la santé restait verte sur un tour où
/// rien n'avait tourné. Le bilan est publié APRÈS le parcours (la forme des boucles voisines) et rendu à l'appelant.
pub(crate) fn tour_des_tenants_sous_bilan(
    tenants: &TenantDbManager,
    boucle: &'static str,
    mut corps: impl FnMut(&str, &Arc<Mutex<Connection>>, &str) -> crate::bilan_de_tick::BilanDeTick,
) -> crate::mesure_environnement::Mesure<u64> {
    let mut bilan = crate::bilan_de_tick::BilanDuPlanificateur::default();
    let parcours = for_each_active_tenant(tenants, |tid, handle, db_path| bilan.absorber(corps(tid, handle, db_path)));
    bilan.absorber(parcours);
    let mesure = bilan.mesure();
    crate::bilan_de_tick::publier(boucle, mesure.clone());
    mesure
}

fn spawn_rule_scheduler(tenants: TenantDbManager) {
        std::thread::spawn(move || loop {
            // `P10.31-j` — le tour (bilan publié compris) est `tour_du_planificateur_des_regles`, joué tel quel par les
            // témoins ; le fil ne garde que le marquage du tick et l'attente entre deux tours.
            let _ = tour_du_planificateur_des_regles(&tenants);
            // #51 DAY-2 OPS : marque le tick du scheduler de règles (santé « détection » = ce tick récent).
            SCHED_RULE_TICKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            SCHED_RULE_LAST_TS.store(now(), std::sync::atomic::Ordering::Relaxed);
            // `P10.21-e` — la cadence déclarée une fois, lue aussi par le plancher de fenêtre des playbooks.
            std::thread::sleep(Duration::from_secs(crate::handlers::playbooks::TOUR_DE_DETECTION_S));
        });
}

/// `P10.31-j` — UN TOUR DU PLANIFICATEUR DES RÈGLES, extrait du fil infini de `spawn_rule_scheduler` (qui l'appelle à
/// chaque tour, puis marque son tick et dort) pour qu'un témoin joue la composition de production : le tour des tenants
/// qui PUBLIE sous `regles`, chaque tenant passé par son corps SOUS FILET (`corps_de_detection_sous_filet`). Rend la
/// mesure publiée.
pub(crate) fn tour_du_planificateur_des_regles(tenants: &TenantDbManager) -> crate::mesure_environnement::Mesure<u64> {
    // P4.1-r — LE BILAN DU TICK : chaque famille rend ce qu'elle a abandonné, ou l'aveu qu'elle n'a
    // pas pu lire sa liste ; le planificateur absorbe tout et PUBLIE avant de marquer son tick. Un
    // tick qui n'a rien évalué ne peut plus passer pour un tick calme sur la surface d'état.
    // `P10.20-b` — la liste des tenants non lue y entre aussi (`tour_des_tenants_sous_bilan`).
    tour_des_tenants_sous_bilan(&tenants, crate::bilan_de_tick::BOUCLE_REGLES, |tid, handle, db_path| {
        corps_de_detection_sous_filet(&tenants, tid, handle, db_path)
    })
}

/// LE CORPS PAR TENANT DU PLANIFICATEUR DES RÈGLES, SOUS FILET (CONC-2) : `tick_de_detection_d_un_tenant` isolé par
/// `catch_unwind` (symétrie avec les boucles connecteurs/destinations/rapports). Un panic dans l'évaluation d'une règle
/// d'UN tenant est capturé : les autres tenants continuent ET le fil planificateur SURVIT (sans ce garde, un panic tuerait
/// le fil infini et la détection s'arrêterait sans un mot). Chemin sain inchangé.
///
/// `P10.31-j` — extrait de `spawn_rule_scheduler` ; appelé par `tour_du_planificateur_des_regles`, que le fil et les
/// témoins jouent. Le bilan d'un corps qui a paniqué est publié et servi à tout lecteur :
/// il ne nomme le tenant qu'en mode à un tenant (`tenant_nomme_dans_le_bilan_publie`) ; le nom part au journal du démon
/// (`ligne_du_tick_de_detection_qui_a_panique`).
pub(crate) fn corps_de_detection_sous_filet(
    tenants: &TenantDbManager,
    tid: &str,
    handle: &Arc<Mutex<Connection>>,
    db_path: &str,
) -> crate::bilan_de_tick::BilanDeTick {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tick_de_detection_d_un_tenant(handle, db_path)));
    match res {
        Ok(b) => b.bilan_de_tick(),
        Err(_) => {
            eprintln!("{}", ligne_du_tick_de_detection_qui_a_panique(tid));
            crate::bilan_de_tick::corps_qui_a_panique(tenant_nomme_dans_le_bilan_publie(tenants, tid))
        }
    }
}

/// `P10.31-j` — LE TENANT QU'UN BILAN PUBLIÉ PEUT NOMMER : le seul tenant (`default`) en mode à un tenant, personne en mode
/// multi-tenant. Le bilan des boucles de fond est un état du PROCESSUS, servi à tout lecteur quel que soit son tenant
/// (`metrics::gather_json`, `/api/system/health`, paquet de diagnostic) ; en mode multi-tenant, l'identifiant d'un tenant
/// y serait lu par les lecteurs de tous les autres. Mode 0 = pas de plan de contrôle, la forme de `for_each_active_tenant`.
pub(crate) fn tenant_nomme_dans_le_bilan_publie<'a>(tenants: &TenantDbManager, tid: &'a str) -> Option<&'a str> {
    if tenants.control.is_none() { Some(tid) } else { None }
}

/// `P10.31-j` — LA LIGNE DE JOURNAL D'UN TICK DE DÉTECTION QUI A PANIQUÉ : elle nomme le tenant, que le bilan publié ne
/// nomme plus en mode multi-tenant. Journal du démon (sortie d'erreur), lu par l'exploitant seul ; l'identifiant passe par
/// la règle de forme du démon (`crypto::tenant_nomme_dans_l_aveu` : `tenant_slug_ok`, sinon `!invalid`).
pub(crate) fn ligne_du_tick_de_detection_qui_a_panique(tid: &str) -> String {
    format!(
        "[detect] panic capturé dans le tick de détection (tenant '{}' isolé) — planificateur préservé, on continue",
        crate::crypto::tenant_nomme_dans_l_aveu(tid)
    )
}

/// `P10.31-j` — LA LIGNE DE JOURNAL D'UNE PASSE DE RÉTENTION QUI A PANIQUÉ, même règle de forme que celle du tick de
/// détection. Le texte est celui d'avant ; seul l'identifiant passe désormais par `tenant_nomme_dans_l_aveu`.
pub(crate) fn ligne_de_la_passe_de_retention_qui_a_panique(tid: &str) -> String {
    format!(
        "[retention] panic capturé dans la passe de rétention (tenant '{}' isolé) — la boucle qui ANCRE le journal \
         d'intégrité SURVIT et le dit ; sans ce filet, le fil mourait et l'ancrage s'arrêtait sans aveu",
        crate::crypto::tenant_nomme_dans_l_aveu(tid)
    )
}

/// `P10.27-z` — LE CORPS DU TICK DE DÉTECTION POUR UN TENANT, extrait du planificateur pour être jugé seul.
///
/// LA SONDE EN TÊTE. Une transaction ORPHELINE sur l'écrivain (laissée ouverte par un geste qui a rendu la main) rend
/// TOUT LE TICK aveugle, pas une seule famille : règles, règles avancées, risque, corrélations, lignes de base,
/// playbooks, battements, notifications, escalades, SLA et engagements écrivent tous par cette connexion, donc DANS
/// l'orpheline — visibles de l'écrivain seul, invisibles de toute autre connexion, perdus au redémarrage. Décision
/// de l'exploitant (2026-09-29) : le tick se déclare aveugle (bilan nommé + compteur des ticks aveugles), n'évalue et n'écrit
/// rien, et n'annule pas la transaction. Les éléments dus le restent, évalués au premier tick sain.
pub(crate) fn tick_de_detection_d_un_tenant(handle: &Arc<Mutex<Connection>>, db_path: &str) -> crate::bilan_de_tick::BilanDuPlanificateur {
    {
        let c = handle.lock();
        if crate::handlers::transaction_validee::signaler_une_transaction_ouverte_hors_de_tout_geste(&c, "tick de détection") {
            let mut b = crate::bilan_de_tick::BilanDuPlanificateur::default();
            b.absorber(crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline(
                crate::bilan_de_tick::BOUCLE_REGLES,
                "tick de détection (toutes les familles)",
            ));
            return b;
        }
    }
    let mut b = crate::bilan_de_tick::BilanDuPlanificateur::default();
    b.absorber(run_due_rules(handle, db_path));
    // `P10.31-j` — `run_due_rules` a déjà vu l'orpheline (une de ses deux sondes) : le tick est déclaré aveugle
    // et compté UNE fois ; il s'arrête là, sans re-sonder ni évaluer une autre famille.
    if les_regles_ont_deja_declare_l_orpheline(&b) { return b; }
    // `P10.31-j` — LA SONDE, REPRISE ENTRE DEUX FAMILLES : chaque famille rend le verrou en sortant, un geste a pu
    // laisser une orpheline avant la suivante. La première sonde qui la voit déclare le tick aveugle et RIEN de ce qui
    // suit n'est évalué ni écrit. L'ENTRE-DEUX seulement : règles avancées, risque, corrélations, lignes de base et
    // playbooks évaluent hors du verrou puis le reprennent pour écrire, et chacune re-sonde à CHAQUE reprise
    // (`ecrivain_sonde_avant_les_ecritures`) ; celle qui y voit l'orpheline rend le tick aveugle, et le tick s'arrête
    // derrière elle sans re-sonder (même test qu'après les règles : un seul compte).
    if orpheline_avant_la_famille(handle, "règles avancées", &mut b) { return b; }
    // #48/#53 : règles « avancées » (fenêtre de suppression / throttle-by-field / per-result),
    // EXCLUES de run_due_rules et traitées à part (comme run_risk_rules). INERTE mode 0 (0 ligne due).
    b.absorber(run_advanced_rules(handle, db_path));
    if les_regles_ont_deja_declare_l_orpheline(&b) { return b; }
    if orpheline_avant_la_famille(handle, "règles de risque", &mut b) { return b; }
    // #24 (RBA) : règles en MODE RISK (risk_score>0, exclues de run_due_rules) -> CONTRIBUENT du
    // risque par entité au lieu de lever une alerte scalaire. INERTE mode 0 (aucune règle risk).
    b.absorber(run_risk_rules(handle, db_path));
    if les_regles_ont_deja_declare_l_orpheline(&b) { return b; }
    // #37 (DÉTECTION AVANCÉE) : corrélation multi-événements stateful (finding-groups de séquence)
    // + baselining statistique UEBA (déviation z-score par entité). MÊMES garanties fail-closed que
    // run_due_rules (erreur/timeout ne fabrique JAMAIS un « tout clair »). INERTE mode 0 (tables
    // correlation/baseline vides -> 0 ligne due -> retour immédiat, tick byte-identique).
    if orpheline_avant_la_famille(handle, "corrélations", &mut b) { return b; }
    b.absorber(run_correlations(handle, db_path));
    if les_regles_ont_deja_declare_l_orpheline(&b) { return b; }
    if orpheline_avant_la_famille(handle, "lignes de base", &mut b) { return b; }
    b.absorber(run_baselines(handle, db_path));
    if les_regles_ont_deja_declare_l_orpheline(&b) { return b; }
    if orpheline_avant_la_famille(handle, "playbooks", &mut b) { return b; }
    b.absorber(run_playbooks(handle, db_path));
    if les_regles_ont_deja_declare_l_orpheline(&b) { return b; }
    if orpheline_avant_la_famille(handle, "battements des capteurs", &mut b) { return b; }
    b.absorber(check_heartbeats(handle));
    if orpheline_avant_la_famille(handle, "notifications", &mut b) { return b; }
    dispatch_notifications(handle);
    if orpheline_avant_la_famille(handle, "escalade des dossiers en retard", &mut b) { return b; }
    escalate_overdue_cases(handle); // #4a — escalade SLA des cases overdue (INERTE si aucun)
    if orpheline_avant_la_famille(handle, "SLA multi-niveau", &mut b) { return b; }
    sla_multilevel_tick(handle); // #39 — breach SLA MULTI-NIVEAU (ack/resolve). EARLY-RETURN si 0 politique (mode 0 : ZÉRO travail)
    // v75 (MODE ENGAGEMENT) : auto-expiry des engagements + recompilation de l'index scope actif
    // (tag d'ingest + guard auto-ban). SELF-GATED sur engagement_enabled() -> mode off = 0 travail
    // (pas de lock, pas de SELECT) = tick byte-identique. Les deux sondes sont sous le même drapeau : mode off, aucune
    // n'est prise (`expire_due_engagements` rendait la main avant tout verrou, il n'est plus appelé du tout).
    if engagement_enabled() {
        if orpheline_avant_la_famille(handle, "expiration des engagements", &mut b) { return b; }
        expire_due_engagements(handle);
        if orpheline_avant_la_famille(handle, "rafraîchissement du périmètre des engagements", &mut b) { return b; }
        let c = handle.lock();
        engagement_scope_refresh(db_path, &c);
    }
    b
}

/// `P10.31-j` — LA SONDE AVANT UNE FAMILLE DU TICK : rend `true` (et verse au bilan le tick aveugle nommé, compté sous
/// la boucle des règles avec la cause de la transaction orpheline) si l'écrivain porte une transaction ouverte hors de
/// tout geste ; le tick s'arrête alors, la famille et toutes les suivantes ne sont ni évaluées ni écrites, et la
/// transaction n'est pas annulée (décision de l'exploitant, 2026-09-29). Le verrou est rendu AVANT que la famille ne tourne :
/// elle le reprend elle-même (le `Mutex` de `parking_lot` n'est pas réentrant).
fn orpheline_avant_la_famille(handle: &Arc<Mutex<Connection>>, famille: &'static str, b: &mut crate::bilan_de_tick::BilanDuPlanificateur) -> bool {
    crochets_de_la_sonde_par_famille::avant_la_famille(handle, famille);
    let orpheline = {
        let c = handle.lock();
        crate::handlers::transaction_validee::signaler_une_transaction_ouverte_hors_de_tout_geste(&c, "tick de détection")
    };
    if orpheline {
        b.absorber(crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline(crate::bilan_de_tick::BOUCLE_REGLES, famille));
        return true;
    }
    crochets_de_la_sonde_par_famille::famille_admise(famille);
    false
}

/// `P10.31-j` — LE BILAN PORTE DÉJÀ L'AVEU DE L'ORPHELINE : `run_due_rules` l'a vue (une de ses deux sondes), ou une
/// des cinq familles qui re-sondent avant d'écrire (`ecrivain_sonde_avant_les_ecritures`), et a versé au bilan le tick
/// aveugle nommé, compté. Le tick s'arrête alors sans re-sonder : une seconde sonde compterait la même orpheline deux
/// fois (deux lignes de journal, « 2 famille(s) » au bilan). Une cécité d'une AUTRE cause (une liste illisible) ne
/// l'arrête pas : la sonde suivante juge l'écrivain comme d'habitude.
pub(crate) fn les_regles_ont_deja_declare_l_orpheline(b: &crate::bilan_de_tick::BilanDuPlanificateur) -> bool {
    let aveu = format!("({})", crate::bilan_de_tick::CAUSE_TRANSACTION_ORPHELINE);
    match b.bilan_de_tick() {
        crate::mesure_environnement::Mesure::Illisible { detail, .. } => detail.contains(&aveu),
        crate::mesure_environnement::Mesure::Lue(_) => false,
    }
}

/// `P10.31-j` — L'ÉCRIVAIN REPRIS POUR LES ÉCRITURES D'UNE FAMILLE, SONDÉ. Règles avancées, risque, corrélations,
/// lignes de base et playbooks évaluent HORS du verrou (parfois des secondes), puis le reprennent pour écrire : un geste a
/// pu laisser une orpheline entre-temps, et l'écrire maintenant la remplirait. C'est la sonde reprise de `run_due_rules`
/// avant ses écritures, à chaque reprise de verrou qui écrit. `Ok` : le verrou, écrivain sans orpheline. `Err` : le tick
/// aveugle nommé (`famille`) dit par la phrase de la REPRISE (`tick_aveugle_par_transaction_orpheline_aux_ecritures` :
/// compilation ou évaluation faite, rien d'écrit à cette reprise), compté sous la boucle des règles avec la cause de
/// l'orpheline ; l'appelant le RETOURNE sans rien écrire, la transaction n'est pas annulée (décision de l'exploitant,
/// 2026-09-29) et le tick s'arrête derrière lui. Ce que la famille a écrit AVANT (un tour de boucle précédent, validé
/// hors de toute orpheline) reste écrit. `site` nomme la reprise pour les témoins seuls (crochet appelé juste avant le
/// verrou).
pub(crate) fn ecrivain_sonde_avant_les_ecritures<'a>(
    handle: &'a Arc<Mutex<Connection>>,
    famille: &'static str,
    site: &'static str,
) -> Result<parking_lot::MutexGuard<'a, Connection>, crate::bilan_de_tick::BilanDeTick> {
    sonder_l_ecrivain_avant_les_ecritures(handle, famille, site, crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline_aux_ecritures)
}

/// `P10.31-j` — LA MÊME SONDE, QUAND LA FAMILLE N'A RIEN COMPILÉ NI ÉVALUÉ CE TICK (les lignes de base dues ont toutes déjà
/// traité leur tranche, ou aucune ne se décode ; les règles de risque dues sont toutes sans cible ; les corrélations dues
/// ont toutes des étapes indécodables) : la phrase de la reprise dirait « après la compilation ou l'évaluation »
/// d'une évaluation qui n'a pas eu lieu. L'aveu est celui de la phase 3 de `run_due_rules` sans règle évaluée
/// (`tick_aveugle_par_transaction_orpheline_aux_ecritures_sans_evaluation`) ; tout le reste (crochet, verrou, compte,
/// retour) est celui de `ecrivain_sonde_avant_les_ecritures`.
pub(crate) fn ecrivain_sonde_avant_les_ecritures_sans_evaluation<'a>(
    handle: &'a Arc<Mutex<Connection>>,
    famille: &'static str,
    site: &'static str,
) -> Result<parking_lot::MutexGuard<'a, Connection>, crate::bilan_de_tick::BilanDeTick> {
    sonder_l_ecrivain_avant_les_ecritures(
        handle,
        famille,
        site,
        crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline_aux_ecritures_sans_evaluation,
    )
}

/// Le corps commun des deux sondes de reprise : seul l'aveu (la phrase) diffère.
fn sonder_l_ecrivain_avant_les_ecritures<'a>(
    handle: &'a Arc<Mutex<Connection>>,
    famille: &'static str,
    site: &'static str,
    aveu: fn(&'static str, &str) -> crate::bilan_de_tick::BilanDeTick,
) -> Result<parking_lot::MutexGuard<'a, Connection>, crate::bilan_de_tick::BilanDeTick> {
    crochets_de_la_sonde_par_famille::avant_les_ecritures(handle, famille, site);
    let conn = handle.lock();
    if crate::handlers::transaction_validee::signaler_une_transaction_ouverte_hors_de_tout_geste(&conn, "tick de détection (écritures)") {
        return Err(aveu(crate::bilan_de_tick::BOUCLE_REGLES, famille));
    }
    Ok(conn)
}

/// `P10.20-b` — essais du préchauffage du cache de bans réseau, une pause entre deux (celle que passe le site).
/// Un essai qui charge applique les bans persistés sans attendre le tick ; si TOUS sont refusés, aucun ban
/// n'est appliqué jusqu'au premier rechargement RÉUSSI du tick, qui peut ne pas être le premier. La cause de
/// chaque refus va au journal par `netban_reload` (dédupliquée). Borné : un démarrage ne se bloque pas sur une
/// base illisible.
pub(crate) const NETBAN_PRECHAUFFAGE_ESSAIS: u32 = 5;

/// Préchauffe le cache de bans réseau, REPRISE BORNÉE : jusqu'à `essais` chargements, `pause` appelée entre
/// deux, le verrou de la base RELÂCHÉ pendant la pause (les écrivains — ingest, API — ne l'attendent pas).
/// La pause est INJECTÉE : le démarrage y passe une attente, un témoin y vérifie que le verrou est libre. Rend le
/// numéro de l'essai qui a chargé, `None` si tous ont été refusés — aucun ban n'est alors appliqué
/// (fail-open, `net_ban_is_blocked`) jusqu'au premier tick réussi, et c'est DIT au journal. Ne refuse pas de
/// démarrer : décision d'exploitant non écrite. `essais` nul compte pour un : un appelant qui passerait 0
/// tenterait quand même un chargement au lieu de dire « refusé 0 fois » sans avoir lu la base.
pub(crate) fn netban_prechauffer(db: &Mutex<Connection>, essais: u32, mut pause: impl FnMut()) -> Option<u32> {
    let essais = essais.max(1);
    for essai in 1..=essais {
        // Le verrou ne vit que le temps du chargement : relâché AVANT la pause.
        let charge = {
            let c = db.lock();
            netban_reload(&c)
        };
        if charge {
            if essai > 1 {
                eprintln!("[plume] netban : préchauffage du cache réussi à l'essai {essai}/{essais}");
            }
            return Some(essai);
        }
        if essai < essais {
            pause();
        }
    }
    eprintln!(
        "[plume] netban : préchauffage du cache refusé {essais} fois ; aucun ban appliqué jusqu'au premier \
         rechargement réussi (tick de 15 s)"
    );
    None
}

/// Préchauffage du démarrage : `NETBAN_PRECHAUFFAGE_ESSAIS` essais, `pause` entre deux (l'attente que passe
/// `spawn_netban_maintenance`).
pub(crate) fn netban_prechauffer_au_demarrage(db: &Mutex<Connection>, pause: impl FnMut()) -> Option<u32> {
    netban_prechauffer(db, NETBAN_PRECHAUFFAGE_ESSAIS, pause)
}

/// BAN NATIF PLUME (chantier ② Phase 1) — thread de maintenance du store live `net_ban`. Charge le cache au
/// boot puis, toutes les 15 s : purge les bans EXPIRÉS de la table + recharge le cache in-mémoire (source de
/// vérité = la table ; capte les écritures du responder root séparé). Sur la base DEFAULT (l'enforcement HTTP
/// est GLOBAL, avant la résolution tenant -> Phase 1 = mono-base ; per-tenant = Phase 2). Fail-STATIC
/// (`netban_reload`) : une lecture ratée garde le dernier bon instantané, une ligne illisible est jugée sur
/// sa ligne (`P10.7-f`). Un préchauffage raté est REPRIS (`netban_prechauffer`, `P10.20-b`) : borné, dit au
/// journal ; seul l'épuisement des essais laisse le cache non initialisé (fail-open) jusqu'au premier tick.
///
/// Le fil joue `netban_maintenance_du_store` avec les pauses et l'horloge de production (1 s entre deux essais du
/// préchauffage, 15 s avant chaque tick, `now()`), sans borne de tours.
fn spawn_netban_maintenance(db: Arc<Mutex<Connection>>) {
    std::thread::spawn(move || {
        netban_maintenance_du_store(
            &db,
            || std::thread::sleep(Duration::from_secs(1)),
            || std::thread::sleep(Duration::from_secs(15)),
            now,
            None,
        );
    });
}

/// `P11.25-a` — LE CORPS DU FIL DE MAINTENANCE, pauses, horloge et nombre de tours INJECTÉS (l'idiome de
/// `netban_prechauffer`) : préchauffage du démarrage (`netban_prechauffer_au_demarrage`, `P10.20-b`,
/// `pause_du_prechauffage` entre deux essais), puis, à chaque tour, `pause_entre_les_ticks` verrou LIBRE, prise du
/// verrou, `horloge()` lue sous le verrou et tick (`netban_tick_de_maintenance` : purge, issue dite, rechargement),
/// verrou relâché à la fin du tour. `tours` : `None` en production (la boucle ne rend jamais la main), `Some(n)` pour
/// un témoin, qui joue exactement `n` tours.
pub(crate) fn netban_maintenance_du_store(
    db: &Mutex<Connection>,
    pause_du_prechauffage: impl FnMut(),
    mut pause_entre_les_ticks: impl FnMut(),
    mut horloge: impl FnMut() -> i64,
    tours: Option<u64>,
) {
    // warm-up : bans persistés effectifs dès le bind
    let _ = netban_prechauffer_au_demarrage(db, pause_du_prechauffage);
    let mut joues: u64 = 0;
    loop {
        if matches!(tours, Some(n) if joues >= n) {
            return;
        }
        pause_entre_les_ticks();
        let c = db.lock();
        netban_tick_de_maintenance(&c, horloge());
        joues += 1;
    }
}

/// `P11.25-a` — UN TICK DE MAINTENANCE du store `net_ban`, verrou de la base tenu par l'appelant : purge des bans
/// échus à `now_ts` (`auth::netban_purger_les_echus`, qui ne juge qu'une échéance ENTIÈRE, comme les poses et le
/// chargement), issue LUE et dite au journal au changement d'état, un refus du support reclassé au rappel tant
/// qu'il persiste (`netban_dire_l_issue_de_la_purge`), PUIS
/// rechargement du cache, joué que la purge ait eu lieu ou non (comportement d'avant). AVANT : `let _ =` sur la
/// purge, un refus du moteur (base verrouillée, E/S) était tu.
pub(crate) fn netban_tick_de_maintenance(c: &Connection, now_ts: i64) {
    let issue = crate::auth::netban_purger_les_echus(c, now_ts);
    netban_dire_l_issue_de_la_purge(&issue, now_ts);
    netban_reload(c);
}

/// Ce que la dernière purge des bans échus a rendu, pour ne dire au journal que les CHANGEMENTS : le tick repasse
/// toutes les 15 s, un refus qui persiste s'écrit une fois.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EtatDeLaPurgeDesBans {
    Faite,
    /// Refusée, avec le code ÉTENDU du moteur (`None` : erreur sans code SQLite). Un code neuf est un état neuf.
    Refusee(Option<i32>),
}

/// Ce que le tick de maintenance retient d'un tick à l'autre : l'état de la dernière purge et l'instant du dernier
/// classement d'un refus (`netban_reclasser_le_refus`).
struct SuiviDeLaPurgeDesBans {
    etat: EtatDeLaPurgeDesBans,
    classe_ts: i64,
}

/// État du processus, lu et posé par le seul tick de maintenance. Départ : `Faite` (une première purge réussie ne
/// s'écrit pas, un premier refus s'écrit).
static NETBAN_DERNIERE_PURGE: std::sync::Mutex<SuiviDeLaPurgeDesBans> =
    std::sync::Mutex::new(SuiviDeLaPurgeDesBans { etat: EtatDeLaPurgeDesBans::Faite, classe_ts: 0 });

/// L'INTERVALLE DE RAPPEL du classement d'un refus qui PERSISTE : le tiers de la fenêtre d'aveu de la santé
/// (`metrics::FENETRE_D_AVEU_DES_ERREURS_DU_SUPPORT_S`, 900 s), soit 300 s. Un refus classé au seul changement d'état
/// laissait l'aveu expirer au bout de 900 s alors que la purge échouait encore toutes les 15 s. Le rappel le tient
/// allumé (et « dernière il y a Ns » reste sous 300 s) en notant le compte, sans ligne `[sqlite]` : celle-ci n'est
/// écrite qu'au changement d'état.
pub(crate) const NETBAN_RAPPEL_DU_CLASSEMENT_S: i64 = crate::metrics::FENETRE_D_AVEU_DES_ERREURS_DU_SUPPORT_S / 3;

/// PURE : le refus de ce tick est-il classé (compte de la santé noté ; ligne `[sqlite]` au seul changement d'état,
/// `netban_dire_l_issue_de_la_purge`) ? Oui quand l'état vient de changer,
/// ou quand le dernier classement date d'au moins `NETBAN_RAPPEL_DU_CLASSEMENT_S` ; une horloge revenue en arrière
/// (`now_ts` antérieur au dernier classement) reclasse aussi, plutôt que de taire le refus jusqu'à la rattraper.
/// L'instant du classement est posé quand la réponse est oui.
pub(crate) fn netban_reclasser_le_refus(classe_ts: &mut i64, etat_change: bool, now_ts: i64) -> bool {
    let rappel_du = now_ts < *classe_ts || now_ts - *classe_ts >= NETBAN_RAPPEL_DU_CLASSEMENT_S;
    if !(etat_change || rappel_du) {
        return false;
    }
    *classe_ts = now_ts;
    true
}

/// PURE : la ligne `[netban]` que l'issue `issue` doit écrire après l'état `dernier`, et l'état posé. `None` quand
/// l'état ne change pas (même issue, même code). Un refus dit sa cause (`sqlite_plafond::decrire_l_erreur` : texte
/// du moteur et code étendu) et ce qui en suit en base ; le retour à une purge réussie se dit aussi.
pub(crate) fn netban_ligne_de_la_purge(dernier: &mut EtatDeLaPurgeDesBans, issue: &rusqlite::Result<usize>) -> Option<String> {
    let etat = match issue {
        Ok(_) => EtatDeLaPurgeDesBans::Faite,
        Err(e) => EtatDeLaPurgeDesBans::Refusee(e.sqlite_error().map(|f| f.extended_code)),
    };
    if etat == *dernier {
        return None;
    }
    *dernier = etat;
    Some(match issue {
        Ok(_) => "[netban] purge des bans échus rétablie".to_string(),
        Err(e) => format!(
            "[netban] WARN purge des bans échus refusée : {} ; les lignes échues restent en base jusqu'à une purge réussie",
            crate::sqlite_plafond::decrire_l_erreur(e)
        ),
    })
}

/// Écrit la ligne de `netban_ligne_de_la_purge` quand l'état change et, pour un refus, le classe : au changement
/// d'état (premier refus, code étendu neuf) par `sqlite_plafond::journaliser_si_erreur_du_support` (ligne `[sqlite]`
/// et compte de la santé si l'erreur accuse le support de la base) ; au rappel (`netban_reclasser_le_refus`, horloge
/// revenue en arrière comprise) tant qu'il persiste, par `sqlite_plafond::noter_sans_ligne_si_erreur_du_support` (le
/// compte seul) : le journal ne dit que les changements, et l'aveu de la santé n'expire pas sous un refus continu.
fn netban_dire_l_issue_de_la_purge(issue: &rusqlite::Result<usize>, now_ts: i64) {
    let mut suivi = NETBAN_DERNIERE_PURGE.lock().unwrap_or_else(|e| e.into_inner());
    let ligne = netban_ligne_de_la_purge(&mut suivi.etat, issue);
    if let Some(ligne) = &ligne {
        eprintln!("{ligne}");
    }
    if let Err(e) = issue {
        if netban_reclasser_le_refus(&mut suivi.classe_ts, ligne.is_some(), now_ts) {
            if ligne.is_some() {
                crate::sqlite_plafond::journaliser_si_erreur_du_support(e);
            } else {
                crate::sqlite_plafond::noter_sans_ligne_si_erreur_du_support(e);
            }
        }
    }
}

fn spawn_connector_tick(tenants: TenantDbManager) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(45)); // après le bind + le 1er rollup
            loop {
                // `P10.20-b` — la liste des tenants non lue entre au bilan publié (`tour_des_tenants_sous_bilan`).
                let _ = tour_des_tenants_sous_bilan(&tenants, crate::bilan_de_tick::BOUCLE_CONNECTEURS, |_tid, handle, db_path| {
                    run_due_connectors(handle, db_path)
                });
                std::thread::sleep(Duration::from_secs(15)); // granularité du scheduler
            }
        });
}

fn spawn_destination_tick(tenants: TenantDbManager) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(50)); // après le bind + le 1er rollup (post-connecteurs)
            loop {
                // `P10.20-b` — la liste des tenants non lue entre au bilan publié (`tour_des_tenants_sous_bilan`).
                let _ = tour_des_tenants_sous_bilan(&tenants, crate::bilan_de_tick::BOUCLE_DESTINATIONS, |_tid, handle, db_path| {
                    run_due_destinations(handle, db_path)
                });
                std::thread::sleep(Duration::from_secs(15)); // granularité du scheduler de sortie
            }
        });
}

/// `P10.7-w` — LE NOM SOUS LEQUEL LA BOUCLE QUI ANCRE REND SON BILAN. Déclaré dans le module de la
/// boucle, comme `overlays_adossement::PASSE_OVERLAYS` l'est dans le module de sa passe.
///
/// SERVI DEPUIS LE 2026-08-31, ET LA PHRASE QUI DISAIT LE CONTRAIRE EST RETIRÉE D'ICI plutôt que
/// démentie plus bas. Elle affirmait qu'une table ÉCRITE était ce que la surface des métriques
/// parcourt, et que cette clé n'y figurait pas. **Cette table n'existe plus** : la surface DÉRIVE
/// désormais sa liste du registre de publication lui-même. Le geste de publier est donc le seul
/// geste — ce qui publie est servi, LE JOUR OÙ ÇA PUBLIE — et l'oubli qui a produit ce défaut ne
/// peut plus se reproduire. La moitié qui ne dérive pas — QUEL composant nommé porte QUELLE passe —
/// reste écrite, mais son oubli est devenu inoffensif : le complément tombe dans un composant
/// résiduel, si bien que la pire faute possible est « montré deux fois », jamais « montré nulle part ».
pub(crate) const BOUCLE_RETENTION: &str = "retention";

/// `P10.7-w` — UNE PASSE DE RÉTENTION SOUS FILET, ET CE QU'ELLE AVOUE. Mesuré le 2026-08-31.
///
/// LE DÉFAUT FERMÉ. `spawn_retention_loop` est le SEUL ancrage PÉRIODIQUE de la chaîne d'intégrité :
/// c'est la seule boucle qui appelle `retention_run_tenant`, donc `sign_checkpoint` (RECOMPTÉ le
/// 2026-08-31 — `sign_checkpoint` a DEUX autres sites, tous deux NON périodiques : un au BOOT dans
/// `server/mod.rs`, un dans la sous-commande `retention` que l'exploitant lance à la main). Elle ne
/// publiait AUCUN bilan et ne portait AUCUN filet — un panic dans la passe tuait le fil, et avec lui
/// l'ancrage, la purge, la compaction plein-texte, le point de reprise WAL et le vieillissement froid.
/// Aucun compteur de tick n'existe pour elle (les seuls sont `SCHED_RULE_*` et `SCHED_ROLLUP_*`) : la
/// mort du fil ne se lisait NULLE PART, pas même à l'heure. Le fil mort, le démon continue de servir et
/// n'ancre plus RIEN jusqu'au prochain redémarrage. `P10.7-v` détecte l'EFFET (une chaîne non ancrée
/// depuis plus de deux cadences est accusée par `ledger::ancrage_en_retard`) — mais il faut aller le
/// LIRE, et un processus qui redémarre souvent ré-ancre à chaque boot, donc n'est jamais accusé.
///
/// REPRENDRE, ET NON MOURIR — LA RAISON EST MESURÉE, PAS CHOISIE :
///   1. c'est ce que fait le seul filet de boucle qui existe déjà ici (`spawn_rule_scheduler`, par
///      `corps_de_detection_sous_filet` : un `catch_unwind` PAR TENANT, l'aveu au bilan, `eprintln`, et on continue) ;
///   2. le verrou d'écriture est un `parking_lot::Mutex` (`main.rs`), qui N'EMPOISONNE PAS : un panic
///      tenu sous le verrou le rend proprement, donc la passe suivante peut écrire. Sous
///      `std::sync::Mutex`, reprendre fabriquerait une boucle qui panique à chaque `lock()` — c'est
///      pourquoi le témoin `la_reprise_retrouve_un_verrou_utilisable` panique VERROU EN MAIN ;
///   3. mourir emporterait la purge et le point de reprise WAL avec l'ancrage — sur un budget de 2 Go,
///      un disque qui ne se purge plus est une seconde panne greffée sur la première.
///
/// L'AVEU EST UN ÉTAT, PAS UN FLUX — ET C'EST LE PIÈGE ÉVITÉ. Les aveux VOISINS écrits en base
/// (`emit_ledger_health`, `emit_disk_health`) sont dédupliqués À L'HEURE (`dedup = …-{ts/3600}`).
/// Or la cadence de CETTE boucle est de 3600 s : la dédup n'y étouffe RIEN en régime permanent (au
/// plus un aveu par passe de toute façon) — elle protège du boot en crashloop, elle ne masque pas une
/// panne durable. Mais elle RENDRAIT une ligne par heure, indistinguable d'un incident isolé dans une
/// liste d'événements. Le bilan, lui, n'est PAS dédupliqué et il est LAST-WRITER-WINS : une passe qui
/// échoue à chaque tour laisse un `Illisible` en place, donc un ROUGE permanent sur la surface
/// (`bilan_de_tick::etat_de_surface`) — un état, qu'aucun lecteur ne peut prendre pour un incident isolé.
/// Corollaire assumé : une passe saine EFFACE l'aveu de la précédente. C'est déjà la sémantique des
/// quatre boucles voisines, et c'est ce qui rend le témoin négatif exigible.
///
/// `passe` est un paramètre pour que l'incident se FABRIQUE au lieu de s'attendre : la production y met
/// `retention_run_tenant`, les témoins y mettent une passe qui panique.
pub(crate) fn passe_de_retention_sous_filet(
    tenants: &TenantDbManager,
    passe: impl Fn(&Arc<Mutex<Connection>>, &str),
) -> crate::mesure_environnement::Mesure<u64> {
    let mut bilan = crate::bilan_de_tick::BilanDuPlanificateur::default();
    let parcours = for_each_active_tenant(tenants, |tid, handle, db_path| {
        // MÊME grain que `spawn_rule_scheduler` : PAR TENANT. Un panic sur la base d'un tenant n'empêche
        // pas les autres d'être purgés ni leur chaîne d'être ancrée.
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| passe(handle, db_path)));
        if res.is_err() {
            // `P10.31-j` — le bilan publié ne nomme le tenant qu'en mode à un tenant ; le journal le nomme toujours.
            bilan.panique(tenant_nomme_dans_le_bilan_publie(tenants, tid));
            eprintln!("{}", ligne_de_la_passe_de_retention_qui_a_panique(tid));
        }
    });
    // `P10.20-b` — une liste des tenants non lue n'a appelé aucune passe : sans son aveu, le bilan publié serait un
    // `Lue(0)` sur un tour qui n'a ni purgé ni ancré personne.
    bilan.absorber(parcours);
    let mesure = bilan.mesure();
    // APRÈS la passe, comme les quatre boucles voisines (`BOUCLE_INGEST`, `BOUCLE_REGLES`,
    // `BOUCLE_CONNECTEURS`, `BOUCLE_DESTINATIONS`, `BOUCLE_RAPPORTS`) : le bilan publié est celui du
    // passage qui vient d'avoir lieu, jamais une intention.
    crate::bilan_de_tick::publier(BOUCLE_RETENTION, mesure.clone());
    mesure
}

fn spawn_retention_loop(tenants: TenantDbManager) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(60));
            loop {
                // `P10.7-w` — LE PASSAGE EST SOUS FILET ET REND SON BILAN. Le corps par tenant est
                // INCHANGÉ : db_path threadé (#18 FIX #2) — le tier cold en dérive une racine DISJOINTE
                // par tenant (jamais le PLUME_COLD_DIR global partagé). Mode 0 : db_path==PLUME_DB ->
                // racine cold HISTORIQUE inchangée. Le reste de la rétention IGNORE db_path.
                passe_de_retention_sous_filet(&tenants, |handle, db_path| retention_run_tenant(handle, db_path));
                std::thread::sleep(Duration::from_secs(3600));
            }
        });
}

fn spawn_report_tick(tenants: TenantDbManager) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(55)); // après le bind + le 1er rollup (post-destinations)
            loop {
                // `P10.20-b` — la liste des tenants non lue entre au bilan publié (`tour_des_tenants_sous_bilan`).
                let _ = tour_des_tenants_sous_bilan(&tenants, crate::bilan_de_tick::BOUCLE_RAPPORTS, |_tid, handle, db_path| {
                    run_due_reports(handle, db_path)
                });
                std::thread::sleep(Duration::from_secs(30)); // granularité du scheduler de rapports
            }
        });
}

fn spawn_custom_roles_refresh(tenants: TenantDbManager) {
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(45));
            if let Some(cp) = tenants.control.as_ref() {
                reload_custom_roles(cp);
            }
        });
}

fn spawn_rollup_loop(tenants: TenantDbManager, rollup_interval: u64, disk_warn_pct: u8, warm_freshness: bool) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(90));
            loop {
                // P4.1-r — les incidents de risque sont une DÉTECTION qui tourne dans cette boucle-ci :
                // leur bilan est publié à part, et la surface « détection » le lit avec celui des règles.
                let mut bilan_risque = crate::bilan_de_tick::BilanDuPlanificateur::default();
                let parcours = for_each_active_tenant(&tenants, |tid, handle, db_path| {
                    {
                        let c = handle.lock();
                        rollup_events(&c);
                        materialize_banned_ip(&c);   // banlist matérialisée (incrémentale, bornée) -> anti-join cheap
                        // #23 — rafraîchit le CACHE de match threat-intel de CE tenant (keyé db_path). Cheap
                        // (lit la petite table `ioc`, exclut les expirés). Vide en mode 0 -> no-op. Discipline
                        // host_rollup : le match-on-ingest lit ce cache O(1), JAMAIS un SELECT par event.
                        ioc_cache_reload(&c, db_path);
                        // #24 (RBA) : matérialise risk_rollup (agrégat par entité, reconstruit depuis la
                        // petite table risk_event -> DECAY fenêtré) + déclenche les alertes risk-based. Mode 0
                        // (aucun risk_event) -> fast-path retour immédiat. JAMAIS un scan de `event`.
                        bilan_risque.absorber(rollup_risk(&c));
                    }
                    // F5 : l'appel `cache_refresh_all_panels` a été RETIRÉ d'ici (boucle rollup 120 s) — la
                    // boucle DÉDIÉE de refresh (`spawn_panel_refresh_loop`, ~10 s) appelle EXACTEMENT la même
                    // fonction avec les mêmes args (même `handle`/`db_path` par-tenant, même `refresh_sem`) et
                    // dérive son ensemble de panneaux EN INTERNE (SELECT ... FROM panel) -> ensemble IDENTIQUE,
                    // à cadence plus fine. Refresh idempotent (INSERT OR REPLACE, borné par refresh_sem) : rien
                    // ne cesse d'être rafraîchi. Cette boucle n'a donc plus besoin du refresh_sem (retiré de sa
                    // signature) ; seule la boucle de refresh dédiée le porte.
                    if warm_freshness {
                        // pré-chauffage TOUS-ENV (#2d) : clé = db_path (env_range_key(None,..)) ; les vues
                        // par-env sont calculées à la demande dans le handler freshness.
                        let nv = compute_freshness_du_tenant(db_path, None, tid); // `P10.29-l` : tenant nommé au journal
                        freshness_map().lock().insert(db_path.to_string(), (Instant::now(), nv));
                    }
                });
                // `P10.20-b` — la liste des tenants non lue : aucun incident de risque évalué, dit par le bilan publié.
                bilan_risque.absorber(parcours);
                // GARDE-FOU #29 : alerte pré-saturation disque — UNE fois par tick (ressource HÔTE, pas
                // par-tenant ; dedup horaire = 1 warn/heure). Mesure le volume de la base par défaut (même
                // PVC que le spool). INERTE si seuil=0. Émis dans la base par défaut (posture host-wide).
                if disk_warn_pct != 0 {
                    let dir = std::path::Path::new(tenants.default_db_path.as_str())
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .map(|d| d.to_string_lossy().into_owned())
                        .unwrap_or_else(|| ".".to_string());
                    { let c = tenants.default_writer.lock();
                        emit_disk_health(&c, &dir, disk_warn_pct, now());
                    }
                }
                // P10.11-a — CE QUE LES REQUÊTES ONT ATTENDU PENDANT CE TICK, et quelle part du tick
                // une passe de vieillissement couvrait. UNE fois par tick (l'accumulateur est de
                // PROCESSUS, pas par-tenant) et dans la base par défaut : exactement la posture
                // host-wide de l'alerte de saturation disque ci-dessus, pour la même raison. Écrire
                // le même accumulateur dans chaque base compterait le même temps d'attente autant de
                // fois qu'il y a de tenants. Onze `INSERT` au plus, verrou tenu pour eux seuls.
                { let c = tenants.default_writer.lock();
                    crate::attente_serie::publier_fenetre(&c, now());
                }
                crate::bilan_de_tick::publier(crate::bilan_de_tick::BOUCLE_RISQUE, bilan_risque.mesure());
                // #51 DAY-2 OPS : marque le tick de rollup (santé « rollups » = ce tick récent).
                SCHED_ROLLUP_TICKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                SCHED_ROLLUP_LAST_TS.store(now(), std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(Duration::from_secs(rollup_interval));
            }
        });
}

/// Le délai avant le premier tour de pré-chauffage : après le bind et le premier rollup. NUL sous les témoins, et
/// seulement là : `spawn_background_jobs` n'est appelé par aucun témoin (seul `server::run` le lance), et le témoin du
/// tenant passé par la boucle (`tests/ecriture_du_cache_refusee_dite_et_reessai_borne.rs`) joue ainsi le site réel sans
/// sommeil.
const DELAI_AVANT_LE_PREMIER_PRECHAUFFAGE: Duration = if cfg!(test) { Duration::ZERO } else { Duration::from_secs(35) };

/// LA BOUCLE DE PRÉ-CHAUFFAGE DES PANNEAUX : un tour (`prechauffer_les_panneaux_de_chaque_tenant`, qui passe à chaque
/// tenant son identifiant) puis `refresh_s` secondes de sommeil, sans fin. `pub(crate)` pour son témoin.
pub(crate) fn spawn_panel_refresh_loop(tenants: TenantDbManager, refresh_sem: Arc<tokio::sync::Semaphore>, refresh_s: u64) {
        std::thread::spawn(move || {
            std::thread::sleep(DELAI_AVANT_LE_PREMIER_PRECHAUFFAGE);
            loop {
                prechauffer_les_panneaux_de_chaque_tenant(&tenants, &refresh_sem);
                std::thread::sleep(Duration::from_secs(refresh_s));
            }
        });
}

/// UN TOUR DE PRÉ-CHAUFFAGE DES PANNEAUX, tenant par tenant : le corps de `spawn_panel_refresh_loop`, sorti pour qu'un
/// témoin joue le site réel. `P10.29-l` — l'identifiant du tenant est passé à `cache_refresh_all_panels`, qui le nomme
/// à chacune de ses lignes `[cache]` (avant, `_tid` était jeté et rien ne disait de quelle base venait l'échec).
pub(crate) fn prechauffer_les_panneaux_de_chaque_tenant(tenants: &TenantDbManager, refresh_sem: &Arc<tokio::sync::Semaphore>) {
    // `P10.20-b` — aucune boucle de pré-chauffage ne publie de bilan : une liste des tenants non lue y est comptée parmi
    // les balayages aveugles et dite au journal par le parcours, et les boucles qui publient la portent à la santé.
    let _liste_non_lue_comptee_par_le_parcours = for_each_active_tenant(tenants, |tid, handle, db_path| {
        cache_refresh_all_panels(handle, db_path, refresh_sem, tid);
    });
}

// ==================================================================================================
// `P10.7-w` — LE FILET DE LA BOUCLE QUI ANCRE, ÉPROUVÉ SUR UN INCIDENT FABRIQUÉ.
//
// POURQUOI CES TÉMOINS VIVENT ICI ET NON SOUS `src/tests/`. Ils publient et relisent tous le bilan de
// la MÊME clé (`BOUCLE_RETENTION`) : ils se sérialisent sur `VERROU_DU_BILAN`, privé à ce module de
// tests, et un témoin placé ailleurs leur volerait la clé en parallèle. La garde DÉRIVÉE, elle, ne
// publie rien (elle lit la SOURCE) et vit sous `src/tests/le_filet_de_la_boucle_qui_ancre.rs`.
//
// AUCUN TÉMOIN CHRONOMÉTRIQUE : la boucle réelle dort 60 s puis 3600 s ; on ne l'attend pas, on
// exerce SA PASSE avec un incident FABRIQUÉ. AUCUN TÉMOIN ADOSSÉ À UN DÉFAUT VIVANT : chacun asserte
// l'état CORRIGÉ et nomme ce que l'arbre rendait avant.
// ==================================================================================================
#[cfg(test)]
mod filet_de_l_ancrage {
    use super::*;
    use crate::mesure_environnement::{Mesure, CAUSE_SOURCE_ILLISIBLE};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Le bilan est un état de PROCESSUS publié sous UNE clé : deux témoins qui la lisent en parallèle
    /// se voleraient leur mesure. Ils prennent ce verrou. (`parking_lot` : pas d'empoisonnement, donc
    /// un témoin qui échoue ne fait pas échouer les autres pour une mauvaise raison.)
    static VERROU_DU_BILAN: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    /// Le chemin de la base du tenant `default`, RELU dans les assertions : une passe qui recevrait un
    /// autre chemin travaillerait sur une autre base, et le tier froid en dérive sa racine.
    const CHEMIN_DEFAULT: &str = "/base/du/tenant/default/plume.db";

    /// Un gestionnaire MODE 0 (`control: None`) : `for_each_active_tenant` y fait EXACTEMENT une
    /// itération, sur `default`. La table `trace` sert à prouver que la passe ÉCRIT vraiment.
    fn un_gestionnaire_mode_0() -> TenantDbManager {
        let conn = Connection::open_in_memory().expect("base mémoire");
        conn.execute_batch("CREATE TABLE trace(n INTEGER)").expect("table de trace");
        TenantDbManager {
            default_db_path: Arc::new(CHEMIN_DEFAULT.to_string()),
            default_writer: Arc::new(Mutex::new(conn)),
            control: None,
            writers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// (W1) LE TÉMOIN NÉGATIF — UNE PASSE SAINE RESTE MUETTE, ET SON BILAN EST UN VRAI ZÉRO.
    ///
    /// Sans lui, un filet qui avouerait TOUJOURS passerait (W2) et (W3) : un aveu inconditionnel n'est
    /// pas un aveu, c'est une alarme qu'on apprend à ne plus lire. Le CONTRÔLE POSITIF (`passages==1`)
    /// est là pour la même raison en sens inverse : un `Lue(0)` rendu par une passe JAMAIS APPELÉE
    /// serait la valeur la plus rassurante du monde.
    #[test]
    fn une_passe_de_retention_saine_reste_muette_et_son_bilan_est_un_vrai_zero() {
        let _v = VERROU_DU_BILAN.lock();
        let mgr = un_gestionnaire_mode_0();
        let passages = AtomicU32::new(0);
        let mesure = passe_de_retention_sous_filet(&mgr, |handle, db_path| {
            assert_eq!(db_path, CHEMIN_DEFAULT, "la passe reçoit le chemin de SA base");
            passages.fetch_add(1, Ordering::Relaxed);
            handle.lock().execute("INSERT INTO trace(n) VALUES(1)", []).expect("la passe écrit vraiment");
        });
        assert_eq!(passages.load(Ordering::Relaxed), 1, "CONTRÔLE POSITIF : sans passage, le zéro qui suit ne prouverait rien");
        assert_eq!(
            mesure,
            Mesure::Lue(0),
            "une passe de rétention SAINE n'a rien à avouer : son bilan est un VRAI zéro, comme celui \
             des quatre boucles voisines"
        );
        assert_eq!(
            crate::bilan_de_tick::dernier(BOUCLE_RETENTION),
            Some(Mesure::Lue(0)),
            "et il est PUBLIÉ — avant ce lot, cette boucle ne publiait RIEN, pas même un tick"
        );
        let (etat, detail) =
            crate::bilan_de_tick::etat_de_surface("green", "rétention à l'heure".to_string(), Some(&Mesure::Lue(0)));
        assert_eq!((etat, detail.as_str()), ("green", "rétention à l'heure"), "une passe saine ne teinte RIEN");
    }

    /// (W2) L'INCIDENT EST FABRIQUÉ, ET IL EST AVOUÉ — LA BOUCLE NE MEURT PLUS EN SILENCE.
    ///
    /// ATTEINDRE la première assertion EST déjà la moitié de la propriété : sans le `catch_unwind`,
    /// ce `panic!` déroulerait le fil de la boucle. Avant ce lot, en production, il l'aurait fait —
    /// l'ancrage du journal d'intégrité se serait arrêté sans qu'aucune surface ne le dise.
    #[test]
    fn une_passe_de_retention_qui_panique_est_avouee_et_la_passe_rend_la_main() {
        let _v = VERROU_DU_BILAN.lock();
        let mgr = un_gestionnaire_mode_0();
        let mesure = passe_de_retention_sous_filet(&mgr, |_handle, _db_path| {
            panic!("incident FABRIQUÉ dans la passe de rétention");
        });
        match &mesure {
            Mesure::Illisible { cause, detail } => {
                assert_eq!(*cause, CAUSE_SOURCE_ILLISIBLE, "la cause reste dans l'ensemble fermé de `S32`");
                assert!(detail.contains("default"), "l'aveu NOMME le tenant dont la passe est tombée : {detail}");
                assert!(detail.contains("paniqué"), "et il dit ce qui est arrivé : {detail}");
            }
            Mesure::Lue(n) => panic!("une passe qui a PANIQUÉ a rendu un compte ({n}) au lieu d'un aveu"),
        }
        assert_eq!(
            crate::bilan_de_tick::dernier(BOUCLE_RETENTION),
            Some(mesure.clone()),
            "l'aveu est PUBLIÉ, et c'est le MÊME que celui rendu à l'appelant"
        );
        let (etat, detail) =
            crate::bilan_de_tick::etat_de_surface("green", "rétention à l'heure".to_string(), Some(&mesure));
        assert_eq!(etat, "red", "une passe d'ancrage qui n'a pas eu lieu est ROUGE, pas une passe calme");
        assert!(detail.contains("AVEUGLE"), "et le détail porte le mot que la surface expose : {detail}");
    }

    /// (W3) LA REPRISE RETROUVE UN VERROU UTILISABLE — C'EST CE QUI REND « REPRENDRE » LÉGITIME ICI.
    ///
    /// LA QUESTION QUE CE TÉMOIN TRANCHE : reprendre après un panic n'est sûr que si le verrou
    /// d'écriture survit à un panic TENU EN MAIN. C'est vrai de `parking_lot::Mutex` (aucun
    /// empoisonnement) et FAUX de `std::sync::Mutex`, où la reprise fabriquerait une boucle qui
    /// panique à chaque `lock()`. Le témoin panique donc VERROU EN MAIN, et exige que la passe
    /// SUIVANTE prenne le verrou et écrive : le jour où quelqu'un échange le type du verrou, il
    /// rougit ici plutôt qu'en production.
    ///
    /// Il épingle aussi le corollaire assumé du canal choisi : le bilan est un ÉTAT last-writer-wins,
    /// donc une passe saine EFFACE l'aveu de la précédente — c'est la sémantique des quatre boucles
    /// voisines, et c'est ce qui interdit de confondre l'aveu avec un flux d'incidents.
    #[test]
    fn la_reprise_retrouve_un_verrou_utilisable_apres_un_panic_tenu_sous_le_verrou() {
        let _v = VERROU_DU_BILAN.lock();
        let mgr = un_gestionnaire_mode_0();
        let avoue = passe_de_retention_sous_filet(&mgr, |handle, _db_path| {
            let c = handle.lock();
            c.execute("INSERT INTO trace(n) VALUES(1)", []).expect("écriture AVANT l'incident");
            panic!("incident FABRIQUÉ, VERROU D'ÉCRITURE EN MAIN");
        });
        assert!(matches!(avoue, Mesure::Illisible { .. }), "le panic sous verrou est avoué comme les autres");

        let sain = passe_de_retention_sous_filet(&mgr, |handle, _db_path| {
            handle
                .lock()
                .execute("INSERT INTO trace(n) VALUES(2)", [])
                .expect("LA PROPRIÉTÉ : le verrou d'écriture est REPRENABLE après un panic tenu en main");
        });
        assert_eq!(sain, Mesure::Lue(0), "la passe suivante s'exécute normalement : la boucle a REPRIS");
        let n: i64 = mgr
            .default_writer
            .lock()
            .query_row("SELECT COUNT(*) FROM trace", [], |r| r.get(0))
            .expect("la base est toujours vivante");
        assert_eq!(n, 2, "les DEUX écritures ont eu lieu — celle d'avant l'incident et celle d'après");
        assert_eq!(
            crate::bilan_de_tick::dernier(BOUCLE_RETENTION),
            Some(Mesure::Lue(0)),
            "et l'aveu a été REMPLACÉ par le bilan de la passe saine : le canal est un ÉTAT, pas un \
             flux — un incident PERMANENT y reste rouge en permanence, un incident RÉSORBÉ s'efface"
        );
    }

    /// (W4) `P10.20-b` — MODE MULTI-TENANT, LISTE DES TENANTS NON LUE : LA MESURE RENDUE ET LA MESURE PUBLIÉE PORTENT
    /// TOUTES DEUX L'AVEU, JAMAIS UN `Lue(0)`.
    ///
    /// POURQUOI ICI : ce témoin publie sous `BOUCLE_RETENTION`, la clé que (W1), (W2) et (W3) relisent ; il prend donc
    /// `VERROU_DU_BILAN`, privé à ce module. Placé sous `src/tests/`, il se volerait la clé avec eux en parallèle.
    ///
    /// CE QU'IL TIENT : un plan de contrôle, deux tenants réels (chacun sa base). Un `Lue(0)` est publié d'abord : une
    /// passe qui ne publierait rien laisserait ce zéro en place. Table des tenants retirée : aucune passe appelée, la
    /// mesure rendue est l'aveu de la liste non lue (cause et détail entiers), la même est publiée, la surface la lit
    /// ROUGE. Contrôle, table remise : la passe est appelée pour les deux tenants, sur la base de chacun, `Lue(0)` rendu
    /// et publié (à la place de l'aveu de l'étape précédente), aucune teinte.
    ///
    /// LA MUTATION QUI LE FAIT ROUGIR : `V_RET_ORDRE` (la mesure prise AVANT `bilan.absorber(parcours)` : `Lue(0)` rendu
    /// et publié sur la liste non lue).
    #[test]
    fn une_passe_de_retention_sur_une_liste_des_tenants_non_lue_rend_et_publie_l_aveu_jamais_un_zero() {
        use crate::mesure_environnement::CAUSE_FORME_INCONNUE;
        let _v = VERROU_DU_BILAN.lock();
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // l'ouverture des bases des tenants lit l'environnement
        let dir = crate::tmp_possede::TmpPossede::neuf("cj7-retention");
        let plan = Connection::open_in_memory().expect("plan de contrôle mémoire");
        crate::state::migrate_control(&plan);
        let chemins: Vec<(&str, String)> =
            ["cj7-ret-a", "cj7-ret-b"].into_iter().map(|t| (t, String::from(&*dir.sous(&format!("{t}.db"))))).collect();
        for (t, chemin) in &chemins {
            plan.execute(
                "INSERT INTO tenant(id,name,key_ref,db_path,created,suspended) VALUES(?1,?1,'',?2,0,0)",
                rusqlite::params![t, chemin],
            )
            .expect("fixture : tenant catalogué");
        }
        let plan = Arc::new(Mutex::new(plan));
        let mgr = TenantDbManager {
            default_db_path: Arc::new(String::from(&*dir.sous("plume.db"))),
            default_writer: Arc::new(Mutex::new(Connection::open_in_memory().expect("base default mémoire"))),
            control: Some(crate::state::ControlPlane { conn: plan.clone(), db_path: Arc::new(":memory:".to_string()) }),
            writers: Arc::new(Mutex::new(HashMap::new())),
        };
        let vus = Mutex::new(Vec::<(String, String)>::new());

        crate::bilan_de_tick::publier(BOUCLE_RETENTION, Mesure::Lue(0));
        plan.lock().execute_batch("ALTER TABLE tenant RENAME TO cj7_tenant;").expect("fixture : table retirée");
        let rendue = passe_de_retention_sous_filet(&mgr, |_handle, db_path| vus.lock().push((String::new(), db_path.to_string())));
        plan.lock().execute_batch("ALTER TABLE cj7_tenant RENAME TO tenant;").expect("fixture : table remise");
        assert!(vus.lock().is_empty(), "liste non lue : aucune passe appelée");
        let aveu = Mesure::Illisible {
            cause: CAUSE_FORME_INCONNUE,
            detail: "1 famille(s) aveugle(s) ce tick — liste des tenants actifs NON LUE (texte du moteur au seul journal du \
                     démon) : aucun tenant n'a été parcouru ce tour (tenants_actifs) ; abandons comptés par ailleurs : 0"
                .to_string(),
        };
        assert_eq!(rendue, aveu, "la mesure RENDUE porte l'aveu de la liste non lue, jamais `Lue(0)`");
        assert_eq!(crate::bilan_de_tick::dernier(BOUCLE_RETENTION), Some(aveu.clone()), "la mesure PUBLIÉE aussi");
        let (etat, _) = crate::bilan_de_tick::etat_de_surface("green", "rétention à l'heure".to_string(), Some(&aveu));
        assert_eq!(etat, "red", "la surface lit ROUGE une passe qui n'a purgé ni ancré personne");

        let rendue = passe_de_retention_sous_filet(&mgr, |handle, db_path| {
            let t = chemins.iter().find(|(_, c)| c == db_path).map(|(t, _)| t.to_string()).unwrap_or_default();
            assert!(!Arc::ptr_eq(handle, &mgr.default_writer), "la passe d'un tenant ne reçoit jamais la base default");
            vus.lock().push((t, db_path.to_string()));
        });
        let mut vus = vus.into_inner();
        vus.sort();
        let attendus: Vec<(String, String)> = chemins.iter().map(|(t, c)| (t.to_string(), c.clone())).collect();
        assert_eq!(vus, attendus, "contrôle, liste lue : la passe de chaque tenant, sur sa base");
        assert_eq!(rendue, Mesure::Lue(0), "contrôle : mesure verte rendue");
        assert_eq!(crate::bilan_de_tick::dernier(BOUCLE_RETENTION), Some(Mesure::Lue(0)), "contrôle : publiée, à la place de l'aveu");
    }
}

/// `P10.31-j` — LES CROCHETS DES TÉMOINS DE LA SONDE PAR FAMILLE, hors des témoins : deux fonctions vides, sans état ni
/// branche. Le module des témoins (plus bas) porte le crochet qu'un témoin pose, appelé juste AVANT la sonde d'une
/// famille, et la trace des familles admises. Les deux vivent EN FIN DE FICHIER : l'instrument
/// `aucun_test_n_ecrit_la_fraicheur_ambiante_des_boucles_de_fond` tient pour zone de test tout ce qui suit le premier
/// attribut de test du fichier, et une écriture de production placée après serait accusée.
#[cfg(not(test))]
mod crochets_de_la_sonde_par_famille {
    use super::*;
    #[inline(always)]
    pub(super) fn avant_la_famille(_db: &Arc<Mutex<Connection>>, _famille: &'static str) {}
    #[inline(always)]
    pub(super) fn famille_admise(_famille: &'static str) {}
    #[inline(always)]
    pub(super) fn avant_les_ecritures(_db: &Arc<Mutex<Connection>>, _famille: &'static str, _site: &'static str) {}
}

/// `P10.31-j` — LES CROCHETS DES TÉMOINS DE LA SONDE PAR FAMILLE, sous les témoins : `AVANT_LA_FAMILLE_DU_TICK` est
/// appelé juste avant la sonde d'une famille, avec son nom (c'est là qu'un témoin ouvre l'orpheline « entre deux
/// familles ») ; `FAMILLES_ADMISES_PAR_LA_SONDE` garde, dans l'ordre, les familles que la sonde a laissées passer ;
/// `AVANT_LES_ECRITURES_DE_LA_FAMILLE` est appelé avant chaque reprise de verrou qui écrit (orpheline « pendant
/// l'évaluation »).
#[cfg(test)]
pub(crate) mod crochets_de_la_sonde_par_famille {
    use super::*;

    /// Le crochet par défaut : ne fait rien.
    pub(crate) fn sans_crochet_de_famille(_db: &Arc<Mutex<Connection>>, _famille: &'static str) {}

    thread_local! {
        pub(crate) static AVANT_LA_FAMILLE_DU_TICK: std::cell::Cell<fn(&Arc<Mutex<Connection>>, &'static str)> =
            const { std::cell::Cell::new(sans_crochet_de_famille) };
        /// Les familles que la sonde a laissées passer, dans l'ordre : ce qu'un témoin relit pour dire qu'aucune famille
        /// n'a tourné après l'orpheline.
        pub(crate) static FAMILLES_ADMISES_PAR_LA_SONDE: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    pub(super) fn avant_la_famille(db: &Arc<Mutex<Connection>>, famille: &'static str) {
        AVANT_LA_FAMILLE_DU_TICK.with(|h| (h.get())(db, famille));
    }

    pub(super) fn famille_admise(famille: &'static str) {
        FAMILLES_ADMISES_PAR_LA_SONDE.with(|v| v.borrow_mut().push(famille));
    }

    /// Le crochet des reprises de verrou qui écrivent, par défaut : ne fait rien.
    pub(crate) fn sans_crochet_d_ecritures(_db: &Arc<Mutex<Connection>>, _famille: &'static str, _site: &'static str) {}

    thread_local! {
        /// Appelé juste avant chaque reprise de verrou qui écrit d'une des cinq familles (`ecrivain_sonde_avant_les_ecritures`),
        /// avec la famille et le site : c'est là qu'un témoin ouvre l'orpheline « pendant l'évaluation ».
        pub(crate) static AVANT_LES_ECRITURES_DE_LA_FAMILLE: std::cell::Cell<fn(&Arc<Mutex<Connection>>, &'static str, &'static str)> =
            const { std::cell::Cell::new(sans_crochet_d_ecritures) };
    }

    pub(super) fn avant_les_ecritures(db: &Arc<Mutex<Connection>>, famille: &'static str, site: &'static str) {
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| (h.get())(db, famille, site));
    }
}
