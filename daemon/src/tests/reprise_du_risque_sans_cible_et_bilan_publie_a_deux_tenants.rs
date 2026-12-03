// =====================================================================================
// `P10.31-j` (restes de la vague CS) — LA REPRISE DES RÈGLES DE RISQUE NE DIT PAS « APRÈS L'ÉVALUATION » QUAND AUCUNE
// N'A ÉTÉ COMPILÉE, ET LE BILAN DE BALAYAGE PUBLIÉ PAR LE TOUR DES TENANTS NE NOMME AUCUN AUTRE TENANT.
//
// MESURÉ SUR 659ad689, AVANT LE CORRECTIF, par ces témoins :
//   * `run_risk_rules` avec des règles de risque dues TOUTES sans cible (type ou champ d'entité vide : comptées en
//     abandon et sautées avant leur compilation), orpheline ouverte devant la phase 3 : le bilan disait « vue en
//     reprenant le verrou pour écrire, après la compilation ou l'évaluation » — rien n'avait été compilé ni évalué
//     (`rrb_risque_toutes_sans_cible_la_reprise_ne_dit_pas_d_evaluation`, rouge) ;
//   * `run_correlations` avec des corrélations dues aux étapes INDÉCODABLES (`'pas du json'`, `'[]'` — le défaut de la
//     colonne `steps`, posable hors des routes) : `eval_correlation` rend l'échec avant toute compilation, et la reprise
//     disait encore « après la compilation ou l'évaluation » (`rrb_correlations_aux_etapes_indecodables_la_reprise_ne_dit_pas_d_evaluation`,
//     rouge sur la base comme après le seul correctif des règles de risque) ;
//   * le témoin de non-fuite de la vague CS jouait le tick du tenant B sans passer par la boucle qui PUBLIE le bilan
//     de balayage (`server::boucles_de_fond::tour_des_tenants_sous_bilan`) : un mutant qui ajoute le tenant du tour à la
//     phrase de l'aveu de transaction orpheline y restait vert. Le code de la base ne fuit pas par cette voie
//     (`rrb_le_bilan_publie_du_tour_ne_nomme_pas_l_autre_tenant` est vert sur la base) : le manque était dans le témoin.
//
// CE QU'ILS TIENNENT : toutes les règles de risque dues sans cible, la reprise emploie la phrase « sans évaluation »
// (même constructeur que la phase 3 de `run_due_rules` et les lignes de base, même cause, un tick compté sur ce fil) ;
// avec une règle compilée au moins — évaluée, ou dont la compilation a été refusée — la phrase de la reprise d'avant,
// à l'octet. De même pour les corrélations : toutes aux étapes indécodables, la phrase « sans évaluation » ; une seule
// aux étapes décodées — compilation refusée, ou compilée puis évaluation ratée — la phrase d'avant ; une corrélation dont
// le fil d'évaluation PANIQUE (déclencheur sous les témoins seuls, par son nom) garde la phrase d'après la compilation,
// l'étape de la panique étant inconnue. En mode multi-tenant, un tour de la boucle des règles joué par `tour_des_tenants_sous_bilan`, une orpheline
// sur la base du tenant B : le bilan publié porte l'aveu de l'orpheline, il est servi, et rien de ce que servent
// `/metrics`, `/api/system/metrics` et `/api/system/health` à un lecteur du tenant A, ni le paquet de diagnostic à son
// administrateur, ne contient l'identifiant de B.
//
// LE BILAN D'UN CORPS QUI A PANIQUÉ (constat de la vérification de la vague CT, antérieur au lot). Sur 659ad689,
// `bilan_de_tick::corps_qui_a_panique(tid)` — appelé par le corps par tenant du planificateur des règles et par la passe
// de rétention (`BilanDuPlanificateur::panique`) — mettait l'identifiant du tenant dans le bilan PUBLIÉ, servi à tout
// lecteur quel que soit son tenant : une sonde temporaire a lu « tenant <B> : le corps du tick a paniqué… » dans
// `/api/system/metrics` et `/api/system/health` servis au lecteur du tenant A. Le journal du planificateur, lui, ne nommait
// AUCUN tenant (« (tenant isolé) »). Désormais, en mode multi-tenant, le bilan publié dit qu'un tenant a vu son corps
// paniquer sans le nommer, et le journal du démon le nomme (règle de forme `tenant_slug_ok`, sinon `!invalid`) ; en mode à
// un tenant, la phrase publiée d'avant, à l'octet (« tenant default : … »).
//
// LE TOUR JOUÉ PAR LE TÉMOIN DE PANIQUE est celui du fil de production : `tour_du_planificateur_des_regles`, la fonction que
// `spawn_rule_scheduler` appelle à chaque tour (tour des tenants qui publie, corps par tenant sous filet) ; un mutant qui y
// appelle le tick sans le filet, ou qui retouche le bilan avant sa publication, le rougit.
//
// CE QU'ILS NE TIENNENT PAS : la boucle infinie de `spawn_rule_scheduler` elle-même (marquage du tick, attente entre deux
// tours) n'est pas jouée ; le témoin orpheline à deux tenants compose encore son propre corps. Le contrôle d'accès des
// routes (les gestionnaires sont appelés directement, avec l'identité du lecteur). Le compte des ticks aveugles reste
// global au processus, ni par tenant ni par environnement. La branche `!invalid` du journal n'est pas jouée par le tour
// (les routes de création n'inscrivent que des identifiants de la forme) : elle est jugée sur les deux lignes seules.
// =====================================================================================
mod reprise_du_risque_sans_cible_et_bilan_publie_a_deux_tenants {
    use super::*;
    use crate::bilan_de_tick::{BOUCLE_REGLES, CAUSE_TRANSACTION_ORPHELINE};
    use crate::handlers::rba::SITE_CONTRIBUTIONS_ET_ETAT_DU_RISQUE;
    use crate::mesure_environnement::Mesure;
    use crate::server::boucles_de_fond::crochets_de_la_sonde_par_famille::{sans_crochet_d_ecritures, AVANT_LES_ECRITURES_DE_LA_FAMILLE};

    const RRB_REPRISE: &str = "règles de risque : aveugle, l'écrivain porte une transaction orpheline (transaction_orpheline_sur_l_ecrivain) — vue en reprenant le verrou pour écrire, après la compilation ou l'évaluation : rien n'est écrit par règles de risque à cette reprise, ce qu'une reprise précédente de ce tick a écrit reste écrit, la transaction n'est pas annulée";
    const RRB_SANS_EVALUATION: &str = "règles de risque : aveugle, l'écrivain porte une transaction orpheline (transaction_orpheline_sur_l_ecrivain) — vue en reprenant le verrou pour écrire, alors qu'aucun élément dû n'a été compilé ni évalué à ce tick : rien n'est écrit par règles de risque à cette reprise, la transaction n'est pas annulée";
    const RRB_REQUETE_EVALUABLE: &str = "search source=rrb | stats count by source";
    const RRB_REQUETE_QUI_NE_COMPILE_PAS: &str = "`macro_inexistante_rrb`";

    fn rrb_fil() -> u64 {
        crate::metrics::ticks_aveugles_de_ce_fil::compte(BOUCLE_REGLES, CAUSE_TRANSACTION_ORPHELINE)
    }

    fn rrb_ouvrir_l_orpheline(db: &Arc<Mutex<Connection>>) {
        db.lock().execute_batch("BEGIN IMMEDIATE; INSERT INTO meta(key,value) VALUES('rrb','1');").expect("fixture : transaction laissée ouverte");
    }

    /// Le crochet des reprises de verrou qui écrivent : ouvre l'orpheline devant la phase 3 des règles de risque.
    fn rrb_crochet_du_risque(db: &Arc<Mutex<Connection>>, famille: &'static str, site: &'static str) {
        if (famille, site) == ("règles de risque", SITE_CONTRIBUTIONS_ET_ETAT_DU_RISQUE) {
            rrb_ouvrir_l_orpheline(db);
        }
    }

    /// Une base migrée, sans règle ni alerte, avec les règles de risque `regles` = (nom, requête, type d'entité, champ
    /// d'entité), dues à chaque tick (`interval_s` nul : un tick sans orpheline ne les retire pas des dues).
    fn rrb_base(tag: &str, regles: &[(&str, &str, &str, &str)]) -> (crate::tmp_possede::TmpPossede, String, Arc<Mutex<Connection>>) {
        let tmp = crate::tmp_possede::TmpPossede::neuf(tag);
        let p = tmp.sous("plume.db").chemin().to_string_lossy().to_string();
        let db = Arc::new(Mutex::new(open_db(&p).unwrap()));
        {
            let conn = db.lock();
            conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
            assert!(migrate(&conn), "fixture : la chaîne de migrations doit aller au bout");
            conn.execute_batch("DELETE FROM rule; DELETE FROM alert;").unwrap();
            for (nom, requete, etype, efield) in regles {
                conn.execute(
                    "INSERT INTO rule(name,enabled,query,is_soql,op,threshold,severity,interval_s,window_s,risk_score,risk_entity_type,risk_entity_field) \
                     VALUES(?1,1,?2,1,'>',0,2,0,3600,5,?3,?4)",
                    params![nom, requete, etype, efield],
                )
                .unwrap();
            }
        }
        (tmp, p, db)
    }

    /// Joue `run_risk_rules` deux fois sur la base de `regles` : d'abord sans orpheline (INSTRUMENT : le bilan doit
    /// valoir `abandons_attendus`, preuve que les règles sont dues et que les abandons sont ceux que le témoin croit),
    /// puis l'orpheline ouverte devant la phase 3 ; rend (bilan, ticks comptés sur ce fil) et ferme l'orpheline.
    fn rrb_jouer(tag: &str, regles: &[(&str, &str, &str, &str)], abandons_attendus: u32) -> (crate::bilan_de_tick::BilanDeTick, u64) {
        let (_t, p, db) = rrb_base(tag, regles);
        assert_eq!(
            crate::handlers::rba::run_risk_rules(&db, &p),
            Mesure::Lue(abandons_attendus),
            "instrument : sans orpheline, les abandons des règles de risque dues ne sont pas ceux de la fixture"
        );
        let avant = rrb_fil();
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(rrb_crochet_du_risque));
        let bilan = crate::handlers::rba::run_risk_rules(&db, &p);
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(sans_crochet_d_ecritures));
        let compte = rrb_fil() - avant;
        let c = db.lock();
        assert!(!c.is_autocommit(), "instrument : la phase 3 des règles de risque n'a pas été atteinte (orpheline jamais ouverte)");
        c.execute_batch("ROLLBACK").expect("fixture : fermeture de l'orpheline");
        (bilan, compte)
    }

    // ---------------------------------------------------------------- A : la reprise des règles de risque

    /// CE QU'IL TIENT : deux règles de risque dues, l'une sans type d'entité, l'autre sans champ d'entité — toutes deux
    /// comptées en abandon, aucune compilée (l'instrument lit les deux abandons sur un tick sans orpheline) ; l'orpheline
    /// vue à la reprise donne la phrase sans évaluation, jamais « après la compilation ou l'évaluation », sous la cause
    /// dédiée ; un tick compté sur ce fil.
    /// MUTANTS : CT1_RISQUE_INIT_VRAI (le drapeau de compilation né vrai), CT1_RISQUE_BRANCHES_INVERSEES.
    #[test]
    fn rrb_risque_toutes_sans_cible_la_reprise_ne_dit_pas_d_evaluation() {
        let (bilan, compte) = rrb_jouer(
            "rrb-sans-cible",
            &[("rrb-sans-type", RRB_REQUETE_EVALUABLE, "", "source"), ("rrb-sans-champ", RRB_REQUETE_EVALUABLE, "host", "")],
            2,
        );
        let detail = bilan.detail().unwrap_or_default().to_string();
        assert!(!detail.contains("après la compilation ou l'évaluation"), "aucune règle de risque n'a été compilée : {detail}");
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: RRB_SANS_EVALUATION.to_string() });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT (témoin négatif) : une règle sans cible ET une règle évaluée (sans abandon) : une compilation a eu
    /// lieu, la phrase de la reprise d'avant, à l'octet ; un tick compté. Le choix se fait sur ce qui a été compilé, pas
    /// sur la présence d'un abandon.
    /// MUTANTS : CT1_RISQUE_DRAPEAU_JAMAIS_POSE, CT1_RISQUE_BRANCHES_INVERSEES.
    #[test]
    fn rrb_risque_une_regle_evaluee_parmi_les_sans_cible_la_reprise_garde_sa_phrase() {
        let (bilan, compte) = rrb_jouer(
            "rrb-une-evaluee",
            &[("rrb-sans-type", RRB_REQUETE_EVALUABLE, "", "source"), ("rrb-evaluee", RRB_REQUETE_EVALUABLE, "host", "source")],
            1,
        );
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: RRB_REPRISE.to_string() });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT (témoin négatif) : la seule règle due a une cible et sa compilation est REFUSÉE (comptée en abandon) :
    /// la compilation a eu lieu, comme pour `run_due_rules` où une règle décodée compte quelle que soit l'issue de sa
    /// compilation ; la phrase de la reprise d'avant, à l'octet.
    /// MUTANT : CT1_RISQUE_DRAPEAU_APRES_COMPILATION (le drapeau posé seulement après une compilation réussie).
    #[test]
    fn rrb_risque_compilation_refusee_compte_comme_compilee() {
        assert!(crate::handlers::detection::rule_sql(RRB_REQUETE_QUI_NE_COMPILE_PAS, true, 3600).is_err(), "fixture : la requête ne compile pas");
        let (bilan, compte) = rrb_jouer("rrb-compil-refusee", &[("rrb-refusee", RRB_REQUETE_QUI_NE_COMPILE_PAS, "host", "source")], 1);
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: RRB_REPRISE.to_string() });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    // ---------------------------------------------------------------- A bis : la reprise des corrélations

    const RRB_CORR_SANS_EVALUATION: &str = "corrélations : aveugle, l'écrivain porte une transaction orpheline (transaction_orpheline_sur_l_ecrivain) — vue en reprenant le verrou pour écrire, alors qu'aucun élément dû n'a été compilé ni évalué à ce tick : rien n'est écrit par corrélations à cette reprise, la transaction n'est pas annulée";
    const RRB_CORR_REPRISE: &str = "corrélations : aveugle, l'écrivain porte une transaction orpheline (transaction_orpheline_sur_l_ecrivain) — vue en reprenant le verrou pour écrire, après la compilation ou l'évaluation : rien n'est écrit par corrélations à cette reprise, ce qu'une reprise précédente de ce tick a écrit reste écrit, la transaction n'est pas annulée";

    fn rrb_crochet_des_correlations(db: &Arc<Mutex<Connection>>, famille: &'static str, site: &'static str) {
        if (famille, site) == ("corrélations", crate::handlers::detection_advanced::SITE_ECRITURES_DES_CORRELATIONS) {
            rrb_ouvrir_l_orpheline(db);
        }
    }

    /// Joue `run_correlations` deux fois sur une base aux corrélations d'étapes `etapes` (JSON brut écrit hors des routes,
    /// dues à chaque tick) : d'abord sans orpheline (INSTRUMENT : toutes comptées en échec d'éval, preuve qu'elles sont
    /// dues et qu'aucune n'a tiré), puis l'orpheline ouverte devant la phase 3 ; rend (bilan, ticks comptés sur ce fil).
    fn rrb_jouer_les_correlations(tag: &str, etapes: &[&str]) -> (crate::bilan_de_tick::BilanDeTick, u64) {
        let (_t, p, db) = rrb_base(tag, &[]);
        {
            let conn = db.lock();
            conn.execute_batch("DELETE FROM correlation;").unwrap();
            for (i, steps) in etapes.iter().enumerate() {
                conn.execute(
                    "INSERT INTO correlation(name,enabled,key_field,entity_type,steps,window_s,interval_s) VALUES(?1,1,'src_ip','ip',?2,3600,0)",
                    params![format!("rrb-corr-{i}"), steps],
                )
                .unwrap();
            }
        }
        assert_eq!(
            crate::handlers::detection_advanced::run_correlations(&db, &p),
            Mesure::Lue(etapes.len() as u32),
            "instrument : sans orpheline, chaque corrélation due de la fixture est un échec d'éval compté"
        );
        let avant = rrb_fil();
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(rrb_crochet_des_correlations));
        let bilan = crate::handlers::detection_advanced::run_correlations(&db, &p);
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(sans_crochet_d_ecritures));
        let compte = rrb_fil() - avant;
        let c = db.lock();
        assert!(!c.is_autocommit(), "instrument : la phase 3 des corrélations n'a pas été atteinte (orpheline jamais ouverte)");
        c.execute_batch("ROLLBACK").expect("fixture : fermeture de l'orpheline");
        (bilan, compte)
    }

    /// CE QU'IL TIENT : deux corrélations dues aux étapes indécodables, un JSON invalide et `'[]'` (le défaut de la colonne
    /// `steps`) — refusées par `parse_corr_steps` avant toute compilation, comptées en échec d'éval (instrument) ;
    /// l'orpheline vue à la reprise donne la phrase sans évaluation, sous la cause dédiée ; un tick compté sur ce fil.
    /// MUTANTS : CT1B_CORR_SANS_CORRECTIF, CT1B_CORR_NEE_COMPILEE, CT1B_CORR_BRANCHES_INVERSEES.
    #[test]
    fn rrb_correlations_aux_etapes_indecodables_la_reprise_ne_dit_pas_d_evaluation() {
        assert!(crate::handlers::detection_advanced::parse_corr_steps("[]").is_err(), "fixture : '[]' ne se décode pas");
        assert!(crate::handlers::detection_advanced::parse_corr_steps("pas du json").is_err(), "fixture : JSON invalide");
        let (bilan, compte) = rrb_jouer_les_correlations("rrb-corr-indecodables", &["pas du json", "[]"]);
        let detail = bilan.detail().unwrap_or_default().to_string();
        assert!(!detail.contains("après la compilation ou l'évaluation"), "aucune corrélation n'a été compilée : {detail}");
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: RRB_CORR_SANS_EVALUATION.to_string() });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT (témoin négatif) : une corrélation indécodable et une autre dont l'unique étape ne compile pas :
    /// les étapes de la seconde ont été décodées et sa compilation tentée, la phrase d'avant, à l'octet.
    /// MUTANTS : CT1B_CORR_JAMAIS_COMPILEE, CT1B_CORR_BRANCHES_INVERSEES.
    #[test]
    fn rrb_correlations_une_compilation_refusee_parmi_les_indecodables_garde_la_phrase() {
        assert!(crate::handlers::detection::rule_sql(RRB_REQUETE_QUI_NE_COMPILE_PAS, true, 3600).is_err(), "fixture : la requête ne compile pas");
        let etape = json!([{ "query": RRB_REQUETE_QUI_NE_COMPILE_PAS }]).to_string();
        let (bilan, compte) = rrb_jouer_les_correlations("rrb-corr-refusee", &["pas du json", &etape]);
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: RRB_CORR_REPRISE.to_string() });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT (témoin négatif) : `'[]'` et une corrélation dont l'étape COMPILE puis dont l'évaluation est ratée
    /// (le résultat n'a pas de colonne `ts`) : une compilation a réussi, la phrase d'avant, à l'octet.
    /// MUTANTS : CT1B_CORR_JAMAIS_COMPILEE, CT1B_CORR_BRANCHES_INVERSEES.
    #[test]
    fn rrb_correlations_une_etape_compilee_parmi_les_indecodables_garde_la_phrase() {
        assert!(crate::handlers::detection::rule_sql(RRB_REQUETE_EVALUABLE, true, 3600).is_ok(), "fixture : la requête compile");
        let etape = json!([{ "query": RRB_REQUETE_EVALUABLE }]).to_string();
        let (bilan, compte) = rrb_jouer_les_correlations("rrb-corr-compilee", &["[]", &etape]);
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: RRB_CORR_REPRISE.to_string() });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    /// CE QU'IL TIENT : une corrélation aux étapes `'[]'` (indécodables) et une corrélation dont le fil d'évaluation
    /// PANIQUE (`CORRELATION_QUI_PANIQUE_SOUS_LES_TEMOINS`, étapes décodables). Instrument, tick sans orpheline : deux
    /// échecs d'éval comptés ; le `last_run` de la corrélation paniquée reste NUL (le repli porte `id: 0`, son `UPDATE` ne
    /// touche aucune ligne) alors que celui de `'[]'` est écrit — preuve que le fil a bien paniqué et que le repli a été
    /// pris. Orpheline devant la phase 3 : le repli compte comme compilé, la phrase d'après la compilation, à l'octet.
    /// MUTANTS : CT1C_REPLI_NON_COMPILE (`compilee: false` dans le repli, le C4 de la vérification), CT1C_DECLENCHEUR_MUET
    /// (le déclencheur de panique retiré : l'instrument rougit).
    #[test]
    fn rrb_correlation_au_fil_panique_la_reprise_garde_la_phrase_d_apres_la_compilation() {
        use crate::handlers::detection_advanced::CORRELATION_QUI_PANIQUE_SOUS_LES_TEMOINS as QUI_PANIQUE;
        let (_t, p, db) = rrb_base("rrb-corr-panique", &[]);
        let etape = json!([{ "query": RRB_REQUETE_EVALUABLE }]).to_string();
        {
            let conn = db.lock();
            conn.execute_batch("DELETE FROM correlation;").unwrap();
            for (nom, steps) in [("rrb-corr-vide", "[]"), (QUI_PANIQUE, etape.as_str())] {
                conn.execute(
                    "INSERT INTO correlation(name,enabled,key_field,entity_type,steps,window_s,interval_s) VALUES(?1,1,'src_ip','ip',?2,3600,0)",
                    params![nom, steps],
                )
                .unwrap();
            }
        }
        assert_eq!(crate::handlers::detection_advanced::run_correlations(&db, &p), Mesure::Lue(2), "instrument : deux échecs d'éval comptés");
        let last_run = |nom: &str| -> Option<i64> {
            db.lock().query_row("SELECT last_run FROM correlation WHERE name=?1", params![nom], |r| r.get(0)).expect("fixture : corrélation")
        };
        assert_eq!(last_run(QUI_PANIQUE), None, "instrument : le fil de la corrélation a paniqué, le repli (`id: 0`) n'écrit pas son `last_run`");
        assert!(last_run("rrb-corr-vide").is_some(), "contrôle : l'échec d'éval ordinaire écrit son `last_run`");
        let avant = rrb_fil();
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(rrb_crochet_des_correlations));
        let bilan = crate::handlers::detection_advanced::run_correlations(&db, &p);
        AVANT_LES_ECRITURES_DE_LA_FAMILLE.with(|h| h.set(sans_crochet_d_ecritures));
        let compte = rrb_fil() - avant;
        {
            let c = db.lock();
            assert!(!c.is_autocommit(), "instrument : la phase 3 des corrélations n'a pas été atteinte (orpheline jamais ouverte)");
            c.execute_batch("ROLLBACK").expect("fixture : fermeture de l'orpheline");
        }
        assert_eq!(bilan, Mesure::Illisible { cause: CAUSE_TRANSACTION_ORPHELINE, detail: RRB_CORR_REPRISE.to_string() });
        assert_eq!(compte, 1, "un tick aveugle compté sur ce fil");
    }

    // ---------------------------------------------------------------- B : le bilan publié par le tour des tenants

    const RRB_ENFANT: &str = "RRB_ENFANT_BILAN_PUBLIE_A_DEUX_TENANTS";
    const RRB_TENANT_A: &str = "rrb-tenant-a";
    const RRB_TENANT_B: &str = "rrb-tenant-b";
    const RRB_FIN_DE_L_ENFANT: &str = "RRB-ENFANT-AU-BOUT";

    /// Le corps entier d'une réponse, en texte.
    async fn rrb_corps(r: axum::response::Response) -> String {
        let octets = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("corps lisible");
        String::from_utf8_lossy(&octets).into_owned()
    }

    /// CE QU'IL TIENT, dans un sous-processus seul (le registre des bilans publiés est global au processus : aucun autre
    /// témoin ne peut y publier entre le tour et la lecture) : en MODE MULTI-TENANT, deux tenants créés par la route du
    /// super-administrateur, un tour de la boucle des règles joué par `tour_des_tenants_sous_bilan` (qui pose le tenant
    /// du tour par `for_each_active_tenant` et PUBLIE le bilan), le corps de chaque tenant étant
    /// `tick_de_detection_d_un_tenant`, une orpheline ouverte sur la base de B avant son tick. Contrôles : les deux
    /// tenants sont parcourus, le bilan rendu et publié sous `regles` porte l'aveu de l'orpheline, et ce détail est
    /// effectivement servi (JSON des métriques, santé, paquet de diagnostic). Puis le corps ENTIER de `/metrics`, de
    /// `/api/system/metrics` et de `/api/system/health` servis à un LECTEUR du tenant A, et du paquet de diagnostic servi
    /// à l'ADMINISTRATEUR du tenant A, ne contiennent l'identifiant de B nulle part.
    /// MUTANTS : CT1_FUITE_PHRASE (le tenant du tour ajouté à la phrase de l'aveu d'orpheline, `V3_FUITE_PHRASE` de la
    /// vérification de la vague CS), CT1_FUITE_DETAIL_PUBLIE (le tenant du tour ajouté au détail absorbé par le bilan du
    /// planificateur, donc au détail des abandons publié).
    #[tokio::test]
    async fn rrb_le_bilan_publie_du_tour_ne_nomme_pas_l_autre_tenant() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(RRB_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args([
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                    "tests::reprise_du_risque_sans_cible_et_bilan_publie_a_deux_tenants::rrb_le_bilan_publie_du_tour_ne_nomme_pas_l_autre_tenant",
                ])
                .env(RRB_ENFANT, "1")
                .output()
                .expect("ré-exécution du binaire de test");
            let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
            assert_eq!(sortie.status.code(), Some(0), "l'enfant a échoué : {stdout}\n{stderr}");
            // Un filtre qui ne désigne plus aucun test sort aussi en 0 : la marque prouve que l'enfant a joué ce corps
            // jusqu'au bout.
            assert!(stdout.contains(RRB_FIN_DE_L_ENFANT), "instrument : l'enfant n'a pas joué le témoin jusqu'au bout : {stdout}\n{stderr}");
            return;
        }
        let (st, _dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "rrb-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for t in [RRB_TENANT_A, RRB_TENANT_B] {
            let r = crate::tenants::tenant_create(
                State(st.clone()),
                crate::secret_des_gestes::presente_de_test(),
                Extension(super_admin.clone()),
                Json(json!({ "id": t, "name": t, "admin": format!("{t}-adm") })),
            )
            .await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }
        let mut visites: Vec<String> = Vec::new();
        let mesure = crate::server::boucles_de_fond::tour_des_tenants_sous_bilan(&st.tenants, BOUCLE_REGLES, |tid, handle, db_path| {
            visites.push(tid.to_string());
            let orpheline = tid == RRB_TENANT_B;
            if orpheline {
                rrb_ouvrir_l_orpheline(handle);
            }
            let bilan = crate::server::boucles_de_fond::tick_de_detection_d_un_tenant(handle, db_path).bilan_de_tick();
            if orpheline {
                handle.lock().execute_batch("ROLLBACK").expect("fixture : fermeture de l'orpheline");
            }
            bilan
        });
        assert!(visites.iter().any(|t| t == RRB_TENANT_A) && visites.iter().any(|t| t == RRB_TENANT_B), "instrument : A et B parcourus : {visites:?}");
        let aveu = format!("({CAUSE_TRANSACTION_ORPHELINE})");
        let detail_publie = mesure.detail().unwrap_or_default().to_string();
        assert!(detail_publie.contains(&aveu), "instrument : le bilan du tour porte l'aveu de l'orpheline de B : {mesure:?}");
        assert_eq!(crate::bilan_de_tick::dernier(BOUCLE_REGLES), Some(mesure.clone()), "instrument : le bilan du tour est PUBLIÉ sous `regles`");
        let lecteur_a = AuthUser { name: "rrb-lecteur".into(), role: "viewer".into(), tenant: RRB_TENANT_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let admin_a = AuthUser { name: "rrb-adm-a".into(), role: "admin".into(), tenant: RRB_TENANT_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let prom = rrb_corps(crate::handlers::system::metrics_endpoint(State(st.clone())).await).await;
        let json_a = serde_json::to_string(&crate::handlers::system::system_metrics(State(st.clone()), Extension(lecteur_a.clone())).await.0).expect("JSON servi");
        let sante_a = serde_json::to_string(&crate::handlers::system::system_health(State(st.clone()), Extension(lecteur_a)).await.0).expect("JSON servi");
        let diag_a = rrb_corps(crate::handlers::system::system_diag(State(st.clone()), Extension(admin_a)).await).await;
        // Le détail publié, tel que la sérialisation JSON l'écrit : la preuve que ce qui est jugé ci-dessous le contient.
        let detail_en_json = serde_json::to_string(&detail_publie).expect("détail sérialisable");
        let detail_en_json = detail_en_json.trim_matches('"');
        assert!(json_a.contains(&format!("\"regles_abandons_detail\":\"{detail_en_json}\"")), "contrôle : /api/system/metrics sert le détail publié : {json_a}");
        assert!(sante_a.contains(detail_en_json), "contrôle : /api/system/health sert le détail publié : {sante_a}");
        assert!(diag_a.contains(&aveu), "contrôle : le paquet de diagnostic porte l'aveu publié : {diag_a}");
        assert!(prom.contains("plume_scheduler_ticks_aveugles_par_cause_total{cause=\"transaction_orpheline_sur_l_ecrivain\"} "), "contrôle : /metrics est servi : {prom}");
        for (route, corps) in [
            ("/metrics", &prom),
            ("/api/system/metrics (lecteur de A)", &json_a),
            ("/api/system/health (lecteur de A)", &sante_a),
            ("/api/system/diag (administrateur de A)", &diag_a),
        ] {
            assert!(!corps.contains(RRB_TENANT_B), "{route} nomme le tenant B : {corps}");
        }
        println!("{RRB_FIN_DE_L_ENFANT}");
    }

    // ---------------------------------------------------------------- C : le bilan d'un corps qui a paniqué

    const RRB_PANIQUE_ENFANT: &str = "RRB_ENFANT_BILAN_DE_PANIQUE_A_DEUX_TENANTS";
    const RRB_PANIQUE_FIN: &str = "RRB-PANIQUE-ENFANT-AU-BOUT";
    const RRB_PANIQUE_A: &str = "rrb-pan-a";
    const RRB_PANIQUE_B: &str = "rrb-pan-b";
    /// Marque de phase écrite sur la sortie d'erreur de l'enfant : le parent découpe le journal par phase.
    const RRB_PHASE: &str = "RRB-PHASE ";
    /// La phrase publiée en mode multi-tenant, écrite ici en entier : un témoin qui la relirait dans la constante du
    /// code jugerait le code par lui-même.
    const RRB_PHRASE_ANONYME: &str =
        "un tenant (nommé au seul journal du démon) : le corps du tick a paniqué, le reste des familles de ce tenant n'a pas été évalué";
    const RRB_PHRASE_MODE_0: &str = "tenant default : le corps du tick a paniqué, le reste des familles n'a pas été évalué";
    const RRB_JOURNAL_DETECT_B: &str =
        "[detect] panic capturé dans le tick de détection (tenant 'rrb-pan-b' isolé) — planificateur préservé, on continue";
    const RRB_JOURNAL_RETENTION_B: &str = "[retention] panic capturé dans la passe de rétention (tenant 'rrb-pan-b' isolé) — la boucle qui ANCRE le journal d'intégrité SURVIT et le dit ; sans ce filet, le fil mourait et l'ancrage s'arrêtait sans aveu";
    const RRB_JOURNAL_DETECT_DEFAULT: &str =
        "[detect] panic capturé dans le tick de détection (tenant 'default' isolé) — planificateur préservé, on continue";
    const RRB_JOURNAL_RETENTION_DEFAULT: &str = "[retention] panic capturé dans la passe de rétention (tenant 'default' isolé) — la boucle qui ANCRE le journal d'intégrité SURVIT et le dit ; sans ce filet, le fil mourait et l'ancrage s'arrêtait sans aveu";

    /// Le tour en cours est-il celui de `tenant` ? (`for_each_active_tenant` le pose en mode multi-tenant.)
    fn rrb_tour_de(tenant: &str) -> bool {
        crate::metrics::mention_du_tenant_du_tour() == format!(" (tenant '{tenant}')")
    }

    thread_local! {
        /// Les tenants du tour vus par le crochet de famille (`crate::metrics::mention_du_tenant_du_tour`), dans l'ordre :
        /// l'instrument qui dit que le tour du planificateur, joué par sa fonction de production, a parcouru A et B.
        static RRB_TOURS_VUS_PAR_LE_CROCHET: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Le crochet de famille du tick : note le tenant du tour, et fait paniquer le tick de détection de B devant sa
    /// deuxième famille.
    fn rrb_panique_sur_b(_db: &Arc<Mutex<Connection>>, famille: &'static str) {
        RRB_TOURS_VUS_PAR_LE_CROCHET.with(|v| v.borrow_mut().push(crate::metrics::mention_du_tenant_du_tour()));
        if famille == "règles avancées" && rrb_tour_de(RRB_PANIQUE_B) {
            panic!("incident fabriqué dans un tick de détection");
        }
    }

    /// Le même, pour tout tenant (mode 0 : aucun tenant du tour n'est posé).
    fn rrb_panique_partout(_db: &Arc<Mutex<Connection>>, famille: &'static str) {
        if famille == "règles avancées" {
            panic!("incident fabriqué dans un tick de détection");
        }
    }

    /// `1 famille(s) aveugle(s)` : le bilan du tour, dont le corps de B (ou du seul tenant) a paniqué, les abandons des
    /// autres corps comptés par ailleurs.
    fn rrb_bilan_d_une_panique(phrase: &str, mesure: &Mesure<u64>) {
        let prefixe = format!("1 famille(s) aveugle(s) ce tick — {phrase} ; abandons comptés par ailleurs : ");
        match mesure {
            Mesure::Illisible { cause, detail } => {
                assert_eq!(*cause, crate::mesure_environnement::CAUSE_SOURCE_ILLISIBLE, "la cause du corps qui a paniqué");
                let reste = detail.strip_prefix(&prefixe).unwrap_or_else(|| panic!("bilan publié : attendu `{prefixe}<n>`, lu `{detail}`"));
                assert!(!reste.is_empty() && reste.chars().all(|c| c.is_ascii_digit()), "bilan publié : le compte des abandons, seul : `{detail}`");
            }
            Mesure::Lue(n) => panic!("un tour dont un corps a paniqué a publié un compte ({n})"),
        }
    }

    /// Les lignes `[detect]` et `[retention]` de la phase `nom` du journal de l'enfant.
    fn rrb_journal_de_la_phase(stderr: &str, nom: &str) -> Vec<String> {
        let debut = stderr.split_once(&format!("{RRB_PHASE}{nom}\n")).unwrap_or_else(|| panic!("instrument : phase {nom} absente : {stderr}")).1;
        let corps = debut.split_once(RRB_PHASE).map(|(c, _)| c).unwrap_or(debut);
        corps.lines().filter(|l| l.starts_with("[detect] ") || l.starts_with("[retention] ")).map(str::to_string).collect()
    }

    /// CE QU'IL TIENT, dans un sous-processus seul (registre des bilans publiés global au processus), en MODE
    /// MULTI-TENANT : trois tenants actifs (`default`, A, B créés par la route du super-administrateur). (1) Un tour du
    /// planificateur des règles par `tour_du_planificateur_des_regles`, la fonction que son fil appelle à chaque tour (A et
    /// B parcourus, relus par le crochet de famille), le tick de B paniquant devant sa deuxième famille : le bilan rendu ET publié sous
    /// `regles` porte la phrase anonyme, à l'octet, une famille aveugle. (2) Une passe de rétention par sa passe
    /// injectable, qui panique sur B et passe sur A : la même phrase publiée sous `retention`. (3) Le corps ENTIER de
    /// `/metrics`, de `/api/system/metrics` et `/api/system/health` servis à un lecteur de A, et du paquet de diagnostic servi
    /// à l'administrateur de A, ne contient l'identifiant de B nulle part ; contrôle : les deux phrases y sont servies.
    /// (4) Le journal du démon (sortie d'erreur de l'enfant, lue par le parent) nomme B : une ligne `[detect]` au tour des
    /// règles, une ligne `[retention]` à la passe, à l'octet, et aucune pour les tenants qui n'ont pas paniqué. (5) MODE À UN
    /// TENANT : le même corps et la même passe, qui paniquent, publient la phrase d'avant (« tenant default : … »), à
    /// l'octet, et le journal nomme `default`.
    /// MUTANTS : CT1C_SANS_CORRECTIF (le bilan nomme le tenant dans tous les modes et la ligne du planificateur est celle
    /// d'avant), CT1C_PUBLIE_NOMME (la règle du nom publiable rend toujours le tenant), CT1C_MODE0_ANONYME (elle ne le rend
    /// jamais), CT1C_PHRASE_TENANT_DU_TOUR (la phrase anonyme suivie du tenant du tour), CT1C_REGLES_NOMME et
    /// CT1C_RETENTION_NOMME (un des deux appelants passe le tenant au constructeur), CT1C_REGLES_JOURNAL_MUET et
    /// CT1C_RETENTION_JOURNAL_MUET (une des deux lignes ne nomme plus le tenant), CT1D_TOUR_SANS_FILET (le tour du
    /// planificateur appelle le tick par tenant sans le filet) et CT1D_TOUR_BILAN_RETOUCHE (le tour retouche le bilan du
    /// corps avant sa publication).
    #[tokio::test]
    async fn rrb_le_bilan_publie_d_un_corps_qui_a_panique_ne_nomme_pas_le_tenant_et_le_journal_le_nomme() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(RRB_PANIQUE_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args([
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                    "tests::reprise_du_risque_sans_cible_et_bilan_publie_a_deux_tenants::rrb_le_bilan_publie_d_un_corps_qui_a_panique_ne_nomme_pas_le_tenant_et_le_journal_le_nomme",
                ])
                .env(RRB_PANIQUE_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
            assert_eq!(sortie.status.code(), Some(0), "l'enfant a échoué : {stdout}\n{stderr}");
            assert!(stdout.contains(RRB_PANIQUE_FIN), "instrument : l'enfant n'a pas joué le témoin jusqu'au bout : {stdout}\n{stderr}");
            assert_eq!(rrb_journal_de_la_phase(&stderr, "regles"), vec![RRB_JOURNAL_DETECT_B.to_string()], "tour des règles : le journal nomme B, seul");
            assert_eq!(rrb_journal_de_la_phase(&stderr, "retention"), vec![RRB_JOURNAL_RETENTION_B.to_string()], "passe de rétention : le journal nomme B, seul");
            assert_eq!(
                rrb_journal_de_la_phase(&stderr, "mode0"),
                vec![RRB_JOURNAL_DETECT_DEFAULT.to_string(), RRB_JOURNAL_RETENTION_DEFAULT.to_string()],
                "mode à un tenant : les deux lignes nomment `default`"
            );
            return;
        }
        use crate::server::boucles_de_fond::crochets_de_la_sonde_par_famille::{sans_crochet_de_famille, AVANT_LA_FAMILLE_DU_TICK};
        use crate::server::boucles_de_fond::{passe_de_retention_sous_filet, tour_du_planificateur_des_regles, BOUCLE_RETENTION};
        let (st, _dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "rrb-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for t in [RRB_PANIQUE_A, RRB_PANIQUE_B] {
            let r = crate::tenants::tenant_create(
                State(st.clone()),
                crate::secret_des_gestes::presente_de_test(),
                Extension(super_admin.clone()),
                Json(json!({ "id": t, "name": t, "admin": format!("{t}-adm") })),
            )
            .await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }

        // (1) Le tour des règles, joué par la fonction que le fil du planificateur appelle à chaque tour.
        eprintln!("{RRB_PHASE}regles");
        RRB_TOURS_VUS_PAR_LE_CROCHET.with(|v| v.borrow_mut().clear());
        AVANT_LA_FAMILLE_DU_TICK.with(|h| h.set(rrb_panique_sur_b));
        let regles = tour_du_planificateur_des_regles(&st.tenants);
        AVANT_LA_FAMILLE_DU_TICK.with(|h| h.set(sans_crochet_de_famille));
        let visites = RRB_TOURS_VUS_PAR_LE_CROCHET.with(|v| v.borrow().clone());
        let vu = |t: &str| visites.iter().any(|m| *m == format!(" (tenant '{t}')"));
        assert!(vu(RRB_PANIQUE_A) && vu(RRB_PANIQUE_B), "instrument : A et B parcourus : {visites:?}");
        rrb_bilan_d_une_panique(RRB_PHRASE_ANONYME, &regles);
        assert_eq!(crate::bilan_de_tick::dernier(BOUCLE_REGLES), Some(regles.clone()), "le bilan du tour est PUBLIÉ sous `regles`");

        // (2) La passe de rétention, passe injectable.
        eprintln!("{RRB_PHASE}retention");
        let passes_de_a = std::sync::atomic::AtomicU32::new(0);
        let retention = passe_de_retention_sous_filet(&st.tenants, |_handle, _db_path| {
            if rrb_tour_de(RRB_PANIQUE_B) {
                panic!("incident fabriqué dans une passe de rétention");
            }
            if rrb_tour_de(RRB_PANIQUE_A) {
                passes_de_a.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        assert_eq!(passes_de_a.load(std::sync::atomic::Ordering::Relaxed), 1, "contrôle : la passe de A a eu lieu");
        assert_eq!(
            retention,
            Mesure::Illisible {
                cause: crate::mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
                detail: format!("1 famille(s) aveugle(s) ce tick — {RRB_PHRASE_ANONYME} ; abandons comptés par ailleurs : 0"),
            },
            "la passe de rétention publie la phrase anonyme"
        );
        assert_eq!(crate::bilan_de_tick::dernier(BOUCLE_RETENTION), Some(retention.clone()), "et elle est PUBLIÉE sous `retention`");

        // (3) Ce qui est servi aux lecteurs du tenant A.
        let lecteur_a = AuthUser { name: "rrb-lecteur".into(), role: "viewer".into(), tenant: RRB_PANIQUE_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let admin_a = AuthUser { name: "rrb-adm-a".into(), role: "admin".into(), tenant: RRB_PANIQUE_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let prom = rrb_corps(crate::handlers::system::metrics_endpoint(State(st.clone())).await).await;
        let json_a = serde_json::to_string(&crate::handlers::system::system_metrics(State(st.clone()), Extension(lecteur_a.clone())).await.0).expect("JSON servi");
        let sante_a = serde_json::to_string(&crate::handlers::system::system_health(State(st.clone()), Extension(lecteur_a)).await.0).expect("JSON servi");
        let diag_a = rrb_corps(crate::handlers::system::system_diag(State(st.clone()), Extension(admin_a)).await).await;
        for (boucle, mesure) in [("regles", &regles), ("retention", &retention)] {
            let detail = serde_json::to_string(mesure.detail().unwrap_or_default()).expect("détail sérialisable");
            assert!(json_a.contains(&format!("\"{boucle}_abandons_detail\":{detail}")), "contrôle : /api/system/metrics sert le bilan `{boucle}` : {json_a}");
        }
        assert!(sante_a.contains(RRB_PHRASE_ANONYME), "contrôle : /api/system/health sert la phrase : {sante_a}");
        assert!(diag_a.contains(RRB_PHRASE_ANONYME), "contrôle : le paquet de diagnostic sert la phrase : {diag_a}");
        assert!(
            prom.contains("plume_scheduler_regles_bilan_lisible{cause=\"source_illisible\"} 0"),
            "contrôle : /metrics dit le tour des règles aveugle : {prom}"
        );
        for (route, corps) in [
            ("/metrics", &prom),
            ("/api/system/metrics (lecteur de A)", &json_a),
            ("/api/system/health (lecteur de A)", &sante_a),
            ("/api/system/diag (administrateur de A)", &diag_a),
        ] {
            assert!(!corps.contains(RRB_PANIQUE_B), "{route} nomme le tenant B : {corps}");
        }

        // (5) Le mode à un tenant : la phrase d'avant, à l'octet.
        eprintln!("{RRB_PHASE}mode0");
        let (_t0, p0, db0) = rrb_base("rrb-pan-mode0", &[]);
        let mode0 = crate::state::TenantDbManager {
            default_db_path: Arc::new(p0),
            default_writer: db0,
            control: None,
            writers: Arc::new(Mutex::new(std::collections::HashMap::new())),
        };
        AVANT_LA_FAMILLE_DU_TICK.with(|h| h.set(rrb_panique_partout));
        let regles0 = tour_du_planificateur_des_regles(&mode0);
        AVANT_LA_FAMILLE_DU_TICK.with(|h| h.set(sans_crochet_de_famille));
        let attendu0 = Mesure::Illisible {
            cause: crate::mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
            detail: format!("1 famille(s) aveugle(s) ce tick — {RRB_PHRASE_MODE_0} ; abandons comptés par ailleurs : 0"),
        };
        assert_eq!(regles0, attendu0, "mode à un tenant : le tour des règles publie la phrase d'avant");
        let retention0 = passe_de_retention_sous_filet(&mode0, |_handle, _db_path| panic!("incident fabriqué dans une passe de rétention"));
        assert_eq!(retention0, attendu0, "mode à un tenant : la passe de rétention publie la phrase d'avant");
        eprintln!("{RRB_PHASE}fin");
        println!("{RRB_PANIQUE_FIN}");
    }

    /// CE QU'IL TIENT : les deux lignes de journal d'un corps qui a paniqué passent l'identifiant par la règle de forme du
    /// démon : un identifiant hors forme (apostrophe, saut de ligne, faux préfixe de ligne) est nommé `!invalid` et
    /// n'apparaît pas ; un identifiant de la forme est nommé tel quel.
    /// MUTANTS : CT1C_DETECT_SANS_FORME, CT1C_RETENTION_SANS_FORME (l'identifiant brut dans la ligne).
    #[test]
    fn rrb_le_journal_d_une_panique_nomme_le_tenant_par_la_regle_de_forme() {
        use crate::server::boucles_de_fond::{ligne_de_la_passe_de_retention_qui_a_panique, ligne_du_tick_de_detection_qui_a_panique};
        let hors_forme = "b' x\n[detect] faux";
        assert!(!crate::state::tenant_slug_ok(hors_forme), "fixture : identifiant hors de la forme");
        assert_eq!(
            ligne_du_tick_de_detection_qui_a_panique(hors_forme),
            "[detect] panic capturé dans le tick de détection (tenant '!invalid' isolé) — planificateur préservé, on continue"
        );
        assert_eq!(
            ligne_de_la_passe_de_retention_qui_a_panique(hors_forme),
            RRB_JOURNAL_RETENTION_B.replace("rrb-pan-b", "!invalid")
        );
        assert_eq!(ligne_du_tick_de_detection_qui_a_panique(RRB_PANIQUE_B), RRB_JOURNAL_DETECT_B, "contrôle : un identifiant de la forme est nommé");
        assert_eq!(ligne_de_la_passe_de_retention_qui_a_panique(RRB_PANIQUE_B), RRB_JOURNAL_RETENTION_B, "contrôle");
    }
}
