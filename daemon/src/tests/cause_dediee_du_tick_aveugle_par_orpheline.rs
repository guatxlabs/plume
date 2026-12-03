// =====================================================================================
// `P10.31-j` (restes de la vague AN) — LE TICK AVEUGLE PAR TRANSACTION ORPHELINE PUBLIE SA CAUSE, LA REPRISE DES
// ÉCRITURES SANS RIEN D'ÉVALUÉ NE DIT PAS « APRÈS L'ÉVALUATION », ET `/metrics` SÉPARE CE CAS DES AUTRES TICKS AVEUGLES
// SANS NOMMER AUCUN TENANT.
//
// MESURÉ SUR c2a2f832, AVANT LE CORRECTIF, par ces témoins (rouges) :
//   * les deux constructeurs (`tick_aveugle_par_transaction_orpheline`, `..._aux_ecritures`) publiaient la cause
//     `source_illisible` : l'exploitant lisait « source illisible » pour un écrivain tenu par une transaction que
//     personne ne termine ; l'ensemble fermé `mesure_environnement::CAUSES` comptait cinq clés, sans celle-ci ;
//   * la phase 3 de `run_due_rules` jouée avec ZÉRO règle due, et la reprise des lignes de base quand toutes les lignes
//     de base dues ont déjà traité leur tranche, rendaient « vue en reprenant le verrou pour écrire, après la
//     compilation ou l'évaluation » — rien n'avait été compilé ni évalué ;
//   * `/metrics` servait `plume_scheduler_ticks_aveugles_total`, un seul nombre sans étiquette qui mêle les ticks
//     aveugles de toutes les causes (liste de travail non lue, marqueurs refusés, transaction orpheline).
//
// CE QU'ILS TIENNENT : les deux constructeurs, et celui de la reprise sans évaluation, publient
// `transaction_orpheline_sur_l_ecrivain`, membre de l'ensemble fermé (six clés, épinglées par
// `tests/mesure_environnement.rs`) ; leurs phrases, leur compteur, leur préfixe et la sous-chaîne « (cause) » sont
// inchangés à l'octet ; `source_illisible` garde ses autres emplois (liste illisible, corps qui a paniqué) ; la phase 3
// avec zéro règle due, ou avec une seule règle due indécodable (comptée en abandon, jamais compilée), et la reprise des
// lignes de base sans aucune évaluation disent qu'aucun élément dû n'a été compilé ni évalué ; avec une règle due ou une
// ligne de base évaluée, la phrase de la reprise reste la même à l'octet ; `/metrics` sert, À CÔTÉ de la série d'avant
// (même nom, même valeur), une série `plume_scheduler_ticks_aveugles_par_cause_total{cause="transaction_orpheline_sur_l_ecrivain"}`
// qui ne compte que ce cas, et la jauge de bilan d'une boucle porte la cause neuve en étiquette ; en mode multi-tenant,
// après un tick aveugle par orpheline sur la base d'un tenant B, rien de ce que `/metrics`, `/api/system/metrics` et le
// paquet de diagnostic servent à un lecteur (ou à l'administrateur) d'un tenant A ne contient l'identifiant de B.
//
// CE QU'ILS NE TIENNENT PAS : la pose du tenant du tour par `state::for_each_active_tenant` (tenue par les témoins
// `TENANT_*` de `dispatch_marqueur_avant_envoi_et_tenant_du_tour.rs`) ; le contrôle d'accès des routes (les gestionnaires
// sont appelés directement, avec l'identité du lecteur) ; la traduction console, jugée par les témoins 189 et 190 du
// harnais `web_esm_harnais.mjs`.
// =====================================================================================
mod cause_dediee_du_tick_aveugle_par_orpheline {
    use super::*;
    use crate::bilan_de_tick::{BOUCLE_REGLES, CAUSE_TRANSACTION_ORPHELINE};
    use crate::mesure_environnement::{Mesure, CAUSES, CAUSE_SOURCE_ILLISIBLE};

    const CDO_AVANT: &str = " : aveugle, l'écrivain porte une transaction orpheline (transaction_orpheline_sur_l_ecrivain) — rien n'est évalué ni écrit par ";
    const CDO_AVANT_QUEUE: &str = " ce tick, la transaction n'est pas annulée";
    const CDO_REPRISE: &str = " : aveugle, l'écrivain porte une transaction orpheline (transaction_orpheline_sur_l_ecrivain) — vue en reprenant le verrou pour écrire, après la compilation ou l'évaluation : rien n'est écrit par ";
    const CDO_REPRISE_QUEUE: &str = " à cette reprise, ce qu'une reprise précédente de ce tick a écrit reste écrit, la transaction n'est pas annulée";
    const CDO_SANS_EVALUATION: &str = " : aveugle, l'écrivain porte une transaction orpheline (transaction_orpheline_sur_l_ecrivain) — vue en reprenant le verrou pour écrire, alors qu'aucun élément dû n'a été compilé ni évalué à ce tick : rien n'est écrit par ";
    const CDO_SANS_EVALUATION_QUEUE: &str = " à cette reprise, la transaction n'est pas annulée";

    fn cdo_fil() -> u64 {
        crate::metrics::ticks_aveugles_de_ce_fil::compte(BOUCLE_REGLES, CAUSE_TRANSACTION_ORPHELINE)
    }

    fn cdo_ouvrir_l_orpheline(db: &Arc<Mutex<Connection>>) {
        db.lock().execute_batch("BEGIN IMMEDIATE; INSERT INTO meta(key,value) VALUES('cdo','1');").expect("fixture : transaction laissée ouverte");
    }

    /// La règle due posée par `cdo_base`.
    #[derive(Clone, Copy)]
    enum CdoRegle {
        /// aucune règle ;
        Aucune,
        /// une règle qui compile et s'évalue ;
        Evaluable,
        /// une règle due dont la ligne ne se décode pas (`threshold` en texte dans une colonne REAL) : comptée en abandon
        /// à la lecture des dues, jamais compilée ni évaluée.
        Indecodable,
    }

    /// Une base migrée, avec la règle `regle`.
    fn cdo_base(tag: &str, regle: CdoRegle) -> (crate::tmp_possede::TmpPossede, String, Arc<Mutex<Connection>>) {
        let tmp = crate::tmp_possede::TmpPossede::neuf(tag);
        let p = tmp.sous("plume.db").chemin().to_string_lossy().to_string();
        let db = Arc::new(Mutex::new(open_db(&p).unwrap()));
        {
            let conn = db.lock();
            conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
            assert!(migrate(&conn), "fixture : la chaîne de migrations doit aller au bout");
            conn.execute_batch("DELETE FROM rule; DELETE FROM alert;").unwrap();
            let seuil = match regle {
                CdoRegle::Aucune => None,
                CdoRegle::Evaluable => Some("0"),
                CdoRegle::Indecodable => Some("'pas-un-nombre'"),
            };
            if let Some(seuil) = seuil {
                conn.execute(
                    &format!(
                        "INSERT INTO rule(name,enabled,query,is_soql,op,threshold,severity,interval_s,window_s) \
                         VALUES('cdo',1,'search source=cdo | stats count',1,'>',{seuil},2,0,3600)"
                    ),
                    [],
                )
                .unwrap();
            }
        }
        (tmp, p, db)
    }

    /// Joue `run_due_rules`, l'orpheline ouverte entre l'évaluation et la phase 3 ; rend (bilan, ticks comptés sur ce fil)
    /// et ferme l'orpheline.
    fn cdo_phase_trois(regle: CdoRegle, tag: &str) -> (crate::bilan_de_tick::BilanDeTick, u64) {
        let (_t, p, db) = cdo_base(tag, regle);
        if let CdoRegle::Indecodable = regle {
            // INSTRUMENT : la règle est due et sa ligne ne se décode pas — un tick sans orpheline la compte en UN abandon
            // (et n'avance pas son `last_run` : elle reste due pour le tick jugé).
            let typ: String = db.lock().query_row("SELECT typeof(threshold) FROM rule WHERE name='cdo'", [], |r| r.get(0)).unwrap();
            assert_eq!(typ, "text", "instrument : le seuil fabriqué n'est plus du texte, la ligne se décoderait");
            assert_eq!(
                crate::handlers::detection::run_due_rules(&db, &p),
                Mesure::Lue(1),
                "instrument : la règle indécodable n'est pas (ou plus) comptée en abandon à la lecture des dues"
            );
        }
        let avant = cdo_fil();
        crate::handlers::detection::AVANT_LES_ECRITURES_DU_TICK.with(|h| h.set(cdo_ouvrir_l_orpheline));
        let bilan = crate::handlers::detection::run_due_rules(&db, &p);
        crate::handlers::detection::AVANT_LES_ECRITURES_DU_TICK.with(|h| h.set(crate::handlers::detection::sans_crochet));
        let compte = cdo_fil() - avant;
        let c = db.lock();
        assert!(!c.is_autocommit(), "instrument : le crochet des écritures n'a pas ouvert l'orpheline");
        c.execute_batch("ROLLBACK").expect("fixture : fermeture de l'orpheline");
        (bilan, compte)
    }

    // ---------------------------------------------------------------- A : la cause dédiée, publiée par les constructeurs

    /// CE QU'IL TIENT : le premier constructeur publie la cause dédiée, sa phrase reste celle d'avant à l'octet, il compte
    /// UN tick sur ce fil sous la même cause.
    /// MUTANT : CS2_PREMIER_SOURCE (la cause d'avant au premier constructeur).
    #[test]
    fn cdo_le_premier_constructeur_publie_la_cause_dediee() {
        let avant = cdo_fil();
        let b = crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline(BOUCLE_REGLES, "famille-cdo");
        assert_eq!(cdo_fil(), avant + 1, "un tick aveugle compté sur ce fil");
        assert_eq!(b, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: format!("famille-cdo{CDO_AVANT}famille-cdo{CDO_AVANT_QUEUE}") });
        assert_eq!(b.cause(), "transaction_orpheline_sur_l_ecrivain", "la clé publiée, écrite en toutes lettres");
    }

    /// CE QU'IL TIENT : le second constructeur publie la cause dédiée, phrase de la reprise inchangée à l'octet, un tick
    /// compté ; une fois absorbé, le planificateur garde cette cause et reconnaît l'aveu (sous-chaîne « (cause) »).
    /// MUTANT : CS2_SECOND_SOURCE.
    #[test]
    fn cdo_le_second_constructeur_publie_la_cause_dediee() {
        let avant = cdo_fil();
        let b = crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline_aux_ecritures(BOUCLE_REGLES, "famille-cdo");
        assert_eq!(cdo_fil(), avant + 1, "un tick aveugle compté sur ce fil");
        assert_eq!(b, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: format!("famille-cdo{CDO_REPRISE}famille-cdo{CDO_REPRISE_QUEUE}") });
        let mut planificateur = crate::bilan_de_tick::BilanDuPlanificateur::default();
        planificateur.absorber(b);
        assert_eq!(planificateur.mesure().cause(), CAUSE_TRANSACTION_ORPHELINE, "le bilan du tick publie la cause dédiée");
        assert!(crate::server::boucles_de_fond::les_regles_ont_deja_declare_l_orpheline(&planificateur), "l'aveu reste reconnu");
    }

    /// CE QU'IL TIENT : l'ensemble des causes reste FERMÉ et contient la cause dédiée ; une jauge `…_lisible` la porte en
    /// étiquette (la borne de cardinalité `debug_assert!` d'`exposition_prom_lisible` l'admet).
    /// MUTANT : CS2_HORS_ENSEMBLE (la cause retirée de `CAUSES`).
    #[test]
    fn cdo_la_cause_dediee_est_dans_l_ensemble_ferme() {
        assert!(CAUSES.contains(&CAUSE_TRANSACTION_ORPHELINE), "la cause dédiée appartient à l'ensemble fermé : {CAUSES:?}");
        let sortie = crate::mesure_environnement::exposition_prom_lisible("plume_cdo_lisible", "la chose", "illisible", CAUSE_TRANSACTION_ORPHELINE);
        assert!(sortie.ends_with("plume_cdo_lisible{cause=\"transaction_orpheline_sur_l_ecrivain\"} 0\n"), "{sortie}");
    }

    /// CE QU'IL TIENT (témoin négatif de A) : `source_illisible` garde ses autres emplois — une liste des dus illisible et
    /// un corps de tick qui a paniqué.
    #[test]
    fn cdo_source_illisible_garde_ses_autres_emplois() {
        let liste = crate::bilan_de_tick::tick_aveugle("règles", &rusqlite::Error::QueryReturnedNoRows);
        assert_eq!(liste.cause(), CAUSE_SOURCE_ILLISIBLE);
        assert_eq!(crate::bilan_de_tick::corps_qui_a_panique(Some("t-cdo")).cause(), CAUSE_SOURCE_ILLISIBLE);
    }

    // ---------------------------------------------------------------- C : la reprise de phase 3, zéro ou une règle due

    /// CE QU'IL TIENT : ZÉRO règle due, orpheline ouverte avant la phase 3 : le bilan dit qu'aucun élément dû n'a été
    /// compilé ni évalué (jamais « après la compilation ou l'évaluation »), sous la cause dédiée, préfixe « règles :
    /// aveugle, » et sous-chaîne « (cause) » gardés, un tick compté sur ce fil.
    /// MUTANTS : CS2_ZERO_REPRISE (la phrase de la reprise rendue même sans évaluation), CS2_TROISIEME_SOURCE.
    #[test]
    fn cdo_zero_regle_due_la_reprise_ne_dit_pas_d_evaluation() {
        let (bilan, compte) = cdo_phase_trois(CdoRegle::Aucune, "cdo-zero");
        let detail = bilan.detail().unwrap_or_default().to_string();
        assert!(!detail.contains("après la compilation ou l'évaluation"), "aucune évaluation n'a eu lieu : {detail}");
        assert_eq!(
            bilan,
            Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: format!("règles{CDO_SANS_EVALUATION}règles{CDO_SANS_EVALUATION_QUEUE}") }
        );
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT : UNE règle due INDÉCODABLE (comptée en abandon à la lecture des dues, l'instrument le vérifie sur un
    /// tick sans orpheline), orpheline ouverte avant la phase 3 : rien n'a été compilé ni évalué, le bilan le dit — la
    /// même phrase que sans aucune règle, sous la cause dédiée, un tick compté sur ce fil. Le choix de la phrase se fait
    /// sur ce qui a été évalué, pas sur l'absence d'abandon.
    /// MUTANT : CS2_BORD_ABANDONS (`results.is_empty() && abandonnees == 0` : la phrase « après la compilation ou
    /// l'évaluation » rendue pour une règle jamais compilée).
    #[test]
    fn cdo_regle_due_indecodable_la_reprise_ne_dit_pas_d_evaluation() {
        let (bilan, compte) = cdo_phase_trois(CdoRegle::Indecodable, "cdo-indecodable");
        let detail = bilan.detail().unwrap_or_default().to_string();
        assert!(!detail.contains("après la compilation ou l'évaluation"), "la seule règle due n'a été ni compilée ni évaluée : {detail}");
        assert_eq!(
            bilan,
            Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: format!("règles{CDO_SANS_EVALUATION}règles{CDO_SANS_EVALUATION_QUEUE}") }
        );
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT (témoin négatif de C) : UNE règle due, même orpheline : la phrase de la reprise d'avant, à l'octet,
    /// sous la cause dédiée ; un tick compté.
    /// MUTANT : CS2_TOUJOURS_SANS_EVALUATION (la phrase sans évaluation rendue même quand une règle a été évaluée).
    #[test]
    fn cdo_une_regle_due_la_reprise_garde_sa_phrase() {
        let (bilan, compte) = cdo_phase_trois(CdoRegle::Evaluable, "cdo-une");
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: format!("règles{CDO_REPRISE}règles{CDO_REPRISE_QUEUE}") });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    // ---------------------------------------------------------------- D : `/metrics` sépare ce cas par une étiquette de cause

    const CDO_ENFANT: &str = "CDO_ENFANT_METRIQUES_PAR_CAUSE";

    /// CE QU'IL TIENT, dans un sous-processus seul (comptes de processus exacts) : deux ticks aveugles par orpheline (les
    /// deux constructeurs) et un d'une autre cause donnent `plume_scheduler_ticks_aveugles_total 3` (série d'avant, même
    /// nom, sans étiquette) et `plume_scheduler_ticks_aveugles_par_cause_total{cause="transaction_orpheline_sur_l_ecrivain"}
    /// 2`, `# HELP` et `# TYPE counter` servis ; le JSON porte le même compte sous `scheduler.ticks_aveugles_par_cause` ;
    /// la jauge de bilan d'une passe aveugle par orpheline porte la cause dédiée en étiquette.
    /// MUTANTS : CS2_PAR_CAUSE_MUET (le compte par cause n'est jamais tenu), CS2_PAR_CAUSE_TOUT (toute cause y est
    /// comptée), CS2_PROM_ABSENTE (la série n'est pas servie).
    #[test]
    fn cdo_metrics_separe_les_ticks_aveugles_par_orpheline() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(CDO_ENFANT).is_ok() {
            let _ = crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline(BOUCLE_REGLES, "famille-cdo");
            let b = crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline_aux_ecritures(BOUCLE_REGLES, "famille-cdo");
            crate::metrics::compter_un_tick_aveugle("cdo_autre", "liste refusée cdo");
            let mut planificateur = crate::bilan_de_tick::BilanDuPlanificateur::default();
            planificateur.absorber(b);
            crate::bilan_de_tick::publier("cdo_passe", planificateur.mesure());
            let conn = test_db();
            let version = crate::handlers::system::VersionDeSchema::Lue(1);
            let j = crate::metrics::gather_json(&conn, "/nonexistent-spool", "", &version, 80);
            println!("CDO-JSON:{}", j.pointer("/scheduler/ticks_aveugles_par_cause").map(|v| v.to_string()).unwrap_or_else(|| "absent".into()));
            let prom = crate::metrics::gather_prom(&conn, "/nonexistent-spool", "", &version, 80);
            for l in prom.lines().filter(|l| l.contains("plume_scheduler_ticks_aveugles") || l.contains("plume_scheduler_cdo_passe_bilan_lisible")) {
                println!("CDO-PROM:{l}");
            }
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::cause_dediee_du_tick_aveugle_par_orpheline::cdo_metrics_separe_les_ticks_aveugles_par_orpheline",
            ])
            .env(CDO_ENFANT, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
        // La première ligne imprimée par l'enfant suit « test <nom> ... » sur la même ligne : la marque est cherchée
        // dans la ligne, pas en tête.
        let prom: Vec<&str> = stdout.lines().filter_map(|l| l.split_once("CDO-PROM:").map(|(_, r)| r)).collect();
        let json: Vec<&str> = stdout.lines().filter_map(|l| l.split_once("CDO-JSON:").map(|(_, r)| r)).collect();
        assert!(prom.contains(&"plume_scheduler_ticks_aveugles_total 3"), "la série d'avant, même nom, tous les ticks : {prom:?}");
        assert!(
            prom.contains(&"plume_scheduler_ticks_aveugles_par_cause_total{cause=\"transaction_orpheline_sur_l_ecrivain\"} 2"),
            "les seuls ticks aveugles par orpheline, étiquetés par leur cause : {prom:?}"
        );
        assert!(prom.contains(&"# TYPE plume_scheduler_ticks_aveugles_par_cause_total counter"), "{prom:?}");
        assert!(prom.iter().any(|l| l.starts_with("# HELP plume_scheduler_ticks_aveugles_par_cause_total ")), "{prom:?}");
        assert_eq!(
            prom.iter().filter(|l| l.starts_with("plume_scheduler_ticks_aveugles_par_cause_total")).count(),
            1,
            "une seule valeur d'étiquette, ensemble fermé : {prom:?}"
        );
        assert_eq!(json, vec!["{\"transaction_orpheline_sur_l_ecrivain\":2}"], "le JSON porte le même compte");
        assert!(
            prom.contains(&"plume_scheduler_cdo_passe_bilan_lisible{cause=\"transaction_orpheline_sur_l_ecrivain\"} 0"),
            "la jauge de bilan porte la cause dédiée : {prom:?}"
        );
    }

    // ---------------------------------------------------------------- E : aucun tenant nommé par ce que servent les métriques

    const CDO_FUITE_A: &str = "cdo-fuite-a";
    const CDO_FUITE_B: &str = "cdo-fuite-b";

    /// Le corps entier d'une réponse, en texte.
    async fn cdo_corps(r: axum::response::Response) -> String {
        let octets = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("corps lisible");
        String::from_utf8_lossy(&octets).into_owned()
    }

    /// CE QU'IL TIENT : en MODE MULTI-TENANT, deux tenants créés par la route du super-administrateur, un tick aveugle par
    /// transaction orpheline sur la base du tenant B par le CHEMIN RÉEL (`state::for_each_active_tenant` pose le tenant du
    /// tour, `run_due_rules` voit l'orpheline). Alors le corps ENTIER de `/metrics`, celui de `/api/system/metrics` servi à
    /// un LECTEUR du tenant A et celui du paquet de diagnostic servi à l'ADMINISTRATEUR du tenant A ne contiennent
    /// l'identifiant de B nulle part (recherche dans tout le texte servi, pas dans un champ). Contrôles : le tick a bien
    /// été vu sur B et compté, et les deux corps de métriques servent la série par cause.
    /// MUTANTS : CS2_FUITE_JSON (une part par tenant remise dans `gather_json`), CS2_FUITE_PROM (une étiquette de tenant
    /// remise dans `gather_prom`).
    #[tokio::test]
    async fn cdo_aucun_tenant_n_est_nomme_par_les_metriques_servies() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let (st, _dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "cdo-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for t in [CDO_FUITE_A, CDO_FUITE_B] {
            let r = crate::tenants::tenant_create(
                State(st.clone()),
                crate::secret_des_gestes::presente_de_test(),
                Extension(super_admin.clone()),
                Json(json!({ "id": t, "name": t, "admin": format!("{t}-adm") })),
            )
            .await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }
        let compte_avant = crate::metrics::TICKS_AVEUGLES_PAR_TRANSACTION_ORPHELINE_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
        let mut visites = Vec::new();
        let mut bilan_de_b = None;
        crate::state::for_each_active_tenant(&st.tenants, |tid, handle, db_path| {
            visites.push(tid.to_string());
            if tid == CDO_FUITE_B {
                cdo_ouvrir_l_orpheline(handle);
                bilan_de_b = Some(crate::handlers::detection::run_due_rules(handle, db_path));
                handle.lock().execute_batch("ROLLBACK").expect("fixture : fermeture de l'orpheline");
            }
        });
        assert!(visites.iter().any(|t| t == CDO_FUITE_A), "instrument : le tenant A est parcouru : {visites:?}");
        assert_eq!(
            bilan_de_b.as_ref().map(|b| b.cause()),
            Some(CAUSE_TRANSACTION_ORPHELINE),
            "instrument : l'orpheline est vue sur la base de B"
        );
        assert!(
            crate::metrics::TICKS_AVEUGLES_PAR_TRANSACTION_ORPHELINE_TOTAL.load(std::sync::atomic::Ordering::Relaxed) > compte_avant,
            "instrument : le tick aveugle de B est compté"
        );
        let lecteur_a = AuthUser { name: "cdo-lecteur".into(), role: "viewer".into(), tenant: CDO_FUITE_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let admin_a = AuthUser { name: "cdo-adm-a".into(), role: "admin".into(), tenant: CDO_FUITE_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let prom = cdo_corps(crate::handlers::system::metrics_endpoint(State(st.clone())).await).await;
        let json_a = serde_json::to_string(&crate::handlers::system::system_metrics(State(st.clone()), Extension(lecteur_a)).await.0).expect("JSON servi");
        let diag_a = cdo_corps(crate::handlers::system::system_diag(State(st.clone()), Extension(admin_a)).await).await;
        assert!(
            prom.contains("plume_scheduler_ticks_aveugles_par_cause_total{cause=\"transaction_orpheline_sur_l_ecrivain\"} "),
            "contrôle : /metrics sert la série par cause : {prom}"
        );
        assert!(json_a.contains("\"ticks_aveugles_par_cause\":{\"transaction_orpheline_sur_l_ecrivain\":"), "contrôle : le JSON sert le compte par cause : {json_a}");
        assert!(diag_a.contains("\"ticks_aveugles_par_cause\""), "contrôle : le paquet porte les métriques : {diag_a}");
        for (route, corps) in [("/metrics", &prom), ("/api/system/metrics (lecteur de A)", &json_a), ("/api/system/diag (administrateur de A)", &diag_a)] {
            assert!(!corps.contains(CDO_FUITE_B), "{route} nomme le tenant B : {corps}");
        }
    }

    // ---------------------------------------------------------------- F : la reprise des lignes de base, sans évaluation

    /// Le crochet des reprises de verrou qui écrivent : ouvre l'orpheline devant la reprise des lignes de base.
    fn cdo_crochet_des_lignes_de_base(db: &Arc<Mutex<Connection>>, famille: &'static str, site: &'static str) {
        if (famille, site) == ("lignes de base", crate::handlers::detection_advanced::SITE_ECRITURES_DES_LIGNES_DE_BASE) {
            cdo_ouvrir_l_orpheline(db);
        }
    }

    /// Joue `run_baselines` sur une base à UNE ligne de base due (`last_run` nul), dont la dernière tranche traitée est
    /// `derniere_tranche` (`None` : jamais traitée, elle est évaluée ; une tranche à venir : déjà traitée, elle ne l'est
    /// pas), l'orpheline ouverte devant la reprise des écritures ; rend (bilan, ticks comptés sur ce fil) et ferme
    /// l'orpheline.
    fn cdo_lignes_de_base(tag: &str, derniere_tranche: Option<i64>) -> (crate::bilan_de_tick::BilanDeTick, u64) {
        use crate::server::boucles_de_fond::crochets_de_la_sonde_par_famille::{sans_crochet_d_ecritures, AVANT_LES_ECRITURES_DE_LA_FAMILLE};
        let (_t, p, db) = cdo_base(tag, CdoRegle::Aucune);
        db.lock()
            .execute(
                "INSERT INTO ueba_baseline(name,enabled,query,entity_field,value_field,bucket_s,last_bucket) \
                 VALUES('cdo',1,'search source=cdo | stats count by host','host','count',3600,?1)",
                params![derniere_tranche],
            )
            .unwrap();
        let avant = cdo_fil();
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(cdo_crochet_des_lignes_de_base));
        let bilan = crate::handlers::detection_advanced::run_baselines(&db, &p);
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(sans_crochet_d_ecritures));
        let compte = cdo_fil() - avant;
        let c = db.lock();
        assert!(!c.is_autocommit(), "instrument : la reprise des lignes de base n'a pas été atteinte (orpheline jamais ouverte)");
        c.execute_batch("ROLLBACK").expect("fixture : fermeture de l'orpheline");
        (bilan, compte)
    }

    /// CE QU'IL TIENT : la seule ligne de base due a DÉJÀ traité sa tranche (dernière tranche à venir), rien n'est évalué ;
    /// l'orpheline vue à la reprise des écritures donne la phrase sans évaluation, jamais « après la compilation ou
    /// l'évaluation », sous la cause dédiée, préfixe « lignes de base : aveugle, » ; un tick compté sur ce fil.
    /// MUTANTS : CS2_BASE_TOUJOURS_APRES (la sonde de la reprise d'après évaluation, même sans évaluation),
    /// CS2_SONDE_SANS_EVAL_APRES (la sonde sans évaluation rend l'aveu d'après évaluation).
    #[test]
    fn cdo_lignes_de_base_deja_traitees_la_reprise_ne_dit_pas_d_evaluation() {
        let (bilan, compte) = cdo_lignes_de_base("cdo-base-traitee", Some(i64::MAX / 2));
        let detail = bilan.detail().unwrap_or_default().to_string();
        assert!(!detail.contains("après la compilation ou l'évaluation"), "aucune ligne de base n'a été évaluée : {detail}");
        assert_eq!(
            bilan,
            Mesure::Illisible {
                cause: CAUSE_TRANSACTION_ORPHELINE,
                detail: format!("lignes de base{CDO_SANS_EVALUATION}lignes de base{CDO_SANS_EVALUATION_QUEUE}")
            }
        );
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT (témoin négatif) : la ligne de base due n'a jamais traité de tranche, elle est évaluée ; l'orpheline
    /// vue à la reprise donne la phrase de la reprise d'avant, à l'octet ; un tick compté.
    /// MUTANT : CS2_BASE_TOUJOURS_SANS (la sonde sans évaluation même après une évaluation).
    #[test]
    fn cdo_ligne_de_base_evaluee_la_reprise_garde_sa_phrase() {
        let (bilan, compte) = cdo_lignes_de_base("cdo-base-evaluee", None);
        assert_eq!(
            bilan,
            Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: format!("lignes de base{CDO_REPRISE}lignes de base{CDO_REPRISE_QUEUE}") }
        );
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }
}
