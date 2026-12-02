// =====================================================================================
// `P10.32-e` (vague CS) — PURGE : L'EXÉCUTION NE SUPPRIME QUE LES LIGNES DU PLAN CONFIRMÉ, JUGÉES IDENTIFIANT PAR
// IDENTIFIANT ; LE REFUS A SON CODE ; LA VENTILATION A SON TÉMOIN.
//
// LE DÉFAUT, MESURÉ ROUGE SUR c2a2f832 par `pei_echange_a_mesure_agregee_egale_refuse_l_execution` : la relecture de la
// transaction d'exécution comparait une mesure AGRÉGÉE (compte, bornes et somme des `id`, bornes de `ts`, ventilation).
// Rétentions posées sur les lignes 20 et 50 et lignes neuves 25 et 45 validées pendant l'attente du `BEGIN IMMEDIATE` :
// la mesure agrégée relue est celle de la confirmation, la purge aboutissait, six lignes détruites
// [10, 25, 30, 40, 45, 60] dont 25 et 45, jamais simulées ni confirmées, et une inscription au registre qui décrit
// l'ensemble confirmé. Le refus de la relecture, quand il venait, réutilisait `stale_token`.
//
// CE QUE CES TÉMOINS JUGENT :
//  - l'échange à mesure agrégée égale est refusé sous `scope_changed`, rien supprimé, rien inscrit ; la variante porte
//    le jeton confirmé et les deux empreintes d'identifiants, recalculées ICI (`pei_empreinte_des_ids`) ;
//  - le refus est rendu AVANT le DELETE (sonde `BEFORE DELETE` posée avec l'échange) ;
//  - la route `purge_apply_route` entière sous attente du verrou : 409, corps ENTIER (phrase écrite ici) ;
//  - chemin nominal et coût : une purge confirmée parcourt les identifiants deux fois, une à la re-simulation (hors
//    transaction) et une dans la transaction d'exécution, chacune sur les N lignes du périmètre (compteur de témoin
//    de `empreinte_des_identifiants`, aucun chronomètre) ; reçu au jeton du plan, une inscription ; la simulation
//    rendue à l'humain (`purge_simulation` : route `/api/purge/plan`, CLI sans `--confirm`) n'en fait AUCUN, rend le
//    même jeton, et son plan n'est pas confirmable (refus `db` nommé) ;
//  - MÊMES IDENTIFIANTS, UNE AUTRE COMPOSANTE : `ts` d'une ligne réécrit pendant l'attente du verrou (borne basse,
//    borne haute) ou source réécrite (ventilation) -> `scope_changed` avec deux empreintes d'identifiants ÉGALES,
//    phrase qui le dit, rien supprimé ni inscrit ; chacune des trois composantes rougit seule quand elle est retirée
//    de la comparaison. `id_lo`, `id_hi`, `id_sum` n'ont pas de témoin propre : l'empreinte les détermine, leur
//    retrait est un mutant équivalent ;
//  - l'empreinte : égale au SHA-256 recalculé ici sur les identifiants croissants, y compris sous
//    `PRAGMA reverse_unordered_selects` (l'ordre vient de `ORDER BY`, pas du hasard du planificateur) ; un seul
//    identifiant changé la change ; périmètre vide = domaine seul ;
//  - le parcours se fait sur la clé primaire sans B-arbre temporaire (`EXPLAIN QUERY PLAN` de la requête exécutée) ;
//  - MÉMOIRE, dans un sous-processus (pic de l'allocateur SQLite de processus, seul test du processus) : sur un
//    périmètre fabriqué de 150 000 lignes (200 000 dans la plage), le pic ajouté par l'empreinte reste sous 256 Kio
//    alors qu'un parcours des mêmes lignes qui trie (contrôle positif de l'instrument) dépasse 1 Mio ;
//  - la ventilation préparée : lignes du périmètre par source (3/2/1), périmètre vide, sources au nom hostile
//    (guillemet et commentaire SQL, séparateurs `:` et `,` de l'empreinte du plan) rendues telles quelles ;
//  - les étapes de PRÉPARATION (`prepare`, refusé par un autorisateur posé sur la première instruction dont la première
//    lecture est la colonne visée) : dans la transaction, la ventilation et l'empreinte refusent en `db` sous leur
//    libellé de préparation, pas celui de la ligne ; au plan, `db` ; une ligne de l'empreinte non lue au plan rend
//    `plan_row_unread` sur son site.
// MUTANTS JOUÉS (variable `VERIF_MUT` sous `cfg!(test)` dans `purge.rs`, retirés du source avant l'indexation), chacun
// vu ROUGE seul sur les témoins de purge (261 témoins du filtre) : `CS1_EMPREINTE_AGREGAT` (l'empreinte ne hache que le
// nombre d'identifiants : échange, sonde, route, empreinte, et (a) (b) (f) à (j) de
// `purge_ensemble_confirme_relu_dans_la_transaction.rs` par leurs empreintes recalculées), `CS1_SANS_COMPARAISON`,
// `CS1_IDS_READ` (empreinte confirmée servie en `ids_read`), `CS1_CODE_STALE` (code ramené à `stale_token` : échange,
// sonde, route, `dar_perimetre_change_…`), `CS1_DECISION` (`scope_changed` hors des décisions : route, loi des codes,
// réponse servie), `CS1_DELETE_AVANT` (DELETE avant la comparaison : la sonde), `CS1_HORS_TX` (mesure de l'exécution
// prise avant le `BEGIN IMMEDIATE` : compteur du chemin nominal, échange, sonde), `CS1_ORDRE` (sans `ORDER BY` :
// `reverse_unordered_selects` et le contrôle mémoire), `CS1_ORDRE_DESC`, `CS1_SANS_NOT_INDEXED` (le plan de la
// fenêtre étroite par source), `CS1_BORNE` (parcours commencé après `id_lo`), `CS1_SANS_GARDE_COMPTE` (refus du
// périmètre changé à compte différent : `pec_retention_seule_…`, `phv_…`), `CS1_DISPLAY` (empreinte confirmée écrite
// pour la relue : route), `CS1_LIBELLE_VENT_PREP` et `CS1_LIBELLE_IDS` (libellés de préparation et de ligne
// confondus), `CS1_PLAN_PREP_PRU` et `CS1_PLAN_LIGNE_DB` (codes de la simulation échangés). Reprise (265 témoins du
// filtre) : `CS2_SANS_TS` (bornes de `ts` relues remplacées par les confirmées : les deux témoins de `ts` réécrit),
// `CS2_SANS_TSLO` et `CS2_SANS_TSHI` (chacun son seul témoin), `CS2_SANS_VENT` (ventilation relue remplacée : source
// réécrite et `dar_perimetre_change_…`), `CS2_SIM_EMPREINTE` (la simulation rendue prend l'empreinte),
// `CS2_CONFIRM_NONE` (plan sans empreinte confirmé avec une empreinte vide), `CS2_ROUTE_PLAN` et `CS2_CLI_PLAN` (route
// et CLI rendent `purge_plan`) : rouges ; `CS2_SANS_IDS_AGREGES` (`id_lo`, `id_hi`, `id_sum` relus remplacés) : 265
// verts, mutant équivalent, l'empreinte des identifiants les détermine.
// CE QUE CES TÉMOINS NE TIENNENT PAS :
//  - le JETON reste agrégé (forme `plume-purge/v1`, épinglée à l'octet par deux témoins et écrite au registre) : un
//    échange à mesure agrégée égale entre la simulation vue par l'humain et la re-simulation qui confirme n'est pas vu ;
//    l'exécution, elle, ne détruit que l'ensemble de la re-simulation ;
//  - coût mesuré en parcours et en lignes, pas en durée sur une base réelle ; le parcours couvre toute la plage
//    `[id_lo, id_hi]`, lignes hors périmètre comprises (pour un périmètre étroit par source, l'essentiel de la
//    plage), deux fois par purge confirmée dont une sous le verrou d'écriture. Un hachage d'ensemble indépendant de
//    l'ordre lirait par l'index du périmètre sans trieur, mais les formes simples (XOR ou somme modulo 2^256 de
//    hachés par identifiant) se laissent mettre en collision par qui choisit les identifiants insérés (système
//    linéaire sur GF(2) pour le XOR, anniversaire généralisé de Wagner pour la somme) : non retenu ;
//  - la borne mémoire est mesurée sur une base en mémoire (pages déjà résidentes) : sur fichier, les pages lues passent
//    par le cache de pages de la connexion, borné par `cache_size`, ce que ce témoin ne mesure pas.
// =====================================================================================

/// Empreinte des identifiants recalculée ICI, hors de `purge.rs` : SHA-256 du domaine `plume-purge-ids/v1` suivi de
/// chaque identifiant en 8 octets gros-boutistes, dans l'ordre donné.
fn pei_empreinte_des_ids(ids: &[i64]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"plume-purge-ids/v1");
    for id in ids {
        h.update(id.to_be_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Identifiants que le DELETE de la transaction atteindrait maintenant (périmètre de `pcr_scope` moins les lignes
/// tenues), croissants.
fn pei_ids_atteints(c: &Connection) -> Vec<i64> {
    let filtre = format!("origin='' AND env_id='prod' AND ts>=0 AND ts<=2000 AND {LEGAL_HOLD_NOT_HELD}");
    let mut st = c.prepare(&format!("SELECT id FROM event WHERE {filtre} ORDER BY id")).unwrap();
    let ids = st.query_map([], |r| r.get::<_, i64>(0)).unwrap().collect::<Result<Vec<i64>, _>>().unwrap();
    ids
}

mod purge_ensemble_des_identifiants_relu_dans_la_transaction {
    use super::*;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    /// ÉCHANGE À MESURE AGRÉGÉE ÉGALE, sur la base à identifiants troués de `pec_semer_troue` (flux-a 10, 20, 30 à ts
    /// 1000..1002 ; flux-b 40, 50, 60 à ts 1003..1005) : rétentions sur la ligne 20 (flux-a, ts 1001) et la ligne 50
    /// (flux-b, ts 1004), lignes neuves 25 (flux-a, ts 1002) et 45 (flux-b, ts 1003), hors des deux rétentions. Compte
    /// (6), bornes des `id` (10, 60), somme des `id` (210), bornes de `ts` (1000, 1005) et ventilation (flux-a:3,
    /// flux-b:3) sont ceux de la mesure confirmée ; l'ensemble ne l'est pas.
    const PEI_ECHANGE: &str = "\
        INSERT INTO legal_hold(name,reason,scope_source,scope_start_ts,scope_end_ts,active,created,created_by) \
          VALUES('litige-ligne-20','','flux-a',1001,1001,1,0,'admin'), \
                ('litige-ligne-50','','flux-b',1004,1004,1,0,'admin'); \
        INSERT INTO event(id,ts,source,category,severity,message,host,env_id,origin,engagement_id) \
          VALUES(25,1002,'flux-a','test',1,'neuve','h1','prod','',''), \
                (45,1003,'flux-b','test',1,'neuve','h1','prod','','');";

    /// Le même échange, plus une sonde : tout DELETE sur `event` avorte en se nommant.
    const PEI_ECHANGE_ET_SONDE: &str = "\
        INSERT INTO legal_hold(name,reason,scope_source,scope_start_ts,scope_end_ts,active,created,created_by) \
          VALUES('litige-ligne-20','','flux-a',1001,1001,1,0,'admin'), \
                ('litige-ligne-50','','flux-b',1004,1004,1,0,'admin'); \
        INSERT INTO event(id,ts,source,category,severity,message,host,env_id,origin,engagement_id) \
          VALUES(25,1002,'flux-a','test',1,'neuve','h1','prod','',''), \
                (45,1003,'flux-b','test',1,'neuve','h1','prod','',''); \
        CREATE TRIGGER pei_sonde_delete BEFORE DELETE ON event BEGIN \
          SELECT RAISE(ABORT, 'sonde P10.32-e : DELETE atteint'); END;";

    const PEI_IDS_CONFIRMES: [i64; 6] = [10, 20, 30, 40, 50, 60];
    const PEI_IDS_ATTEINTS: [i64; 6] = [10, 25, 30, 40, 45, 60];

    /// Phrase de `scope_changed` écrite ICI.
    fn pei_phrase(jeton: &str, confirmee: &str, relue: &str) -> String {
        format!(
            "REFUS — PÉRIMÈTRE CHANGÉ DEPUIS LA CONFIRMATION : relu sous le verrou d'écriture, juste avant la \
             suppression, l'ensemble des 6 ligne(s) que la purge détruirait n'est plus celui que le jeton {jeton} a \
             confirmé (empreinte des identifiants confirmée {confirmee}, relue {relue} ; égales, ce sont les mêmes \
             lignes, mais leur ventilation par source ou leurs bornes de `ts` ont changé). Des lignes sont entrées dans \
             le périmètre ou en sont sorties (rétention légale posée, ingestion) entre la confirmation et l'exécution. \
             Rien n'est supprimé ni inscrit au registre. Re-simuler et re-confirmer."
        )
    }

    /// Exige `scope_changed` sur l'échange : jeton confirmé, empreintes des identifiants confirmés et atteints, compte ;
    /// rien supprimé, rien inscrit, mesure agrégée relue égale à la confirmée.
    fn pei_exiger_le_refus_de_l_echange(
        tag: &str,
        r: &Result<PurgeReceipt, PurgeRefusal>,
        jeton: &str,
        avant: &(Vec<i64>, i64),
        confirmee: &(i64, i64, i64, i64, i64, i64, String),
        a: &Connection,
    ) {
        let ids = pec_ids(a);
        match r {
            Err(PurgeRefusal::ScopeChanged { token, ids_confirmed, ids_read, rows }) => {
                assert_eq!(token, jeton, "{tag} : `token` est le jeton confirmé");
                assert_eq!(ids_confirmed, &pei_empreinte_des_ids(&PEI_IDS_CONFIRMES), "{tag} : `ids_confirmed`");
                assert_eq!(ids_read, &pei_empreinte_des_ids(&PEI_IDS_ATTEINTS), "{tag} : `ids_read`");
                assert_eq!(*rows, 6, "{tag} : `rows`");
            }
            Err(e) => panic!("{tag} : refus `{}` : {e}", purge_refusal_code(e)),
            Ok(recu) => {
                let detruites: Vec<i64> =
                    [10_i64, 20, 25, 30, 40, 45, 50, 60].into_iter().filter(|id| !ids.contains(id)).collect();
                panic!(
                    "{tag} : l'échange passe — {} ligne(s) détruite(s) {detruites:?} (dont 25 et 45, jamais simulées ni \
                     confirmées), restent {ids:?}, registre {} -> {}",
                    recu.rows_deleted,
                    avant.1,
                    pcr_registre(a)
                )
            }
        }
        assert_eq!(purge_refusal_code(r.as_ref().err().unwrap()), "scope_changed", "{tag} : code du refus");
        assert_eq!(ids, vec![10, 20, 25, 30, 40, 45, 50, 60], "{tag} : rien supprimé");
        assert_eq!(pcr_registre(a), avant.1, "{tag} : rien inscrit au registre");
        assert_eq!(pei_ids_atteints(a), PEI_IDS_ATTEINTS.to_vec(), "{tag} : instrument — identifiants atteints");
        assert_eq!(&pec_mesure_atteinte(a), confirmee, "{tag} : instrument — mesure agrégée relue ÉGALE à la confirmée");
    }

    #[test]
    fn pei_echange_a_mesure_agregee_egale_refuse_l_execution() {
        let tag = "pei-echange";
        let (r, jeton, avant, confirmee, a, _p) = pec_executer_pendant_l_attente_du_verrou(tag, pec_semer_troue, PEI_ECHANGE);
        assert_eq!(phv_holds_actifs(&a), 2, "{tag} : instrument — les deux rétentions sont validées et actives");
        pei_exiger_le_refus_de_l_echange(tag, &r, &jeton, &avant, &confirmee, &a);
    }

    /// Le refus est rendu AVANT le DELETE : avec la sonde, un DELETE atteint sortirait en `db` « sonde ».
    #[test]
    fn pei_echange_refuse_avant_le_delete() {
        let tag = "pei-echange-sonde";
        let (r, jeton, avant, confirmee, a, _p) =
            pec_executer_pendant_l_attente_du_verrou(tag, pec_semer_troue, PEI_ECHANGE_ET_SONDE);
        pei_exiger_le_refus_de_l_echange(tag, &r, &jeton, &avant, &confirmee, &a);
    }

    /// LA ROUTE ENTIÈRE sous attente du verrou, sur la base trouée : plan servi, échange validé pendant le
    /// `BEGIN IMMEDIATE` de la route d'exécution -> 409, corps entier, rien supprimé ni inscrit.
    #[tokio::test]
    async fn pei_route_entiere_sert_scope_changed() {
        let _ouverte = porte_de_purge_de_temoin::ouvrir();
        let tag = "pei-route";
        let path = ff_tmp_path(tag);
        {
            let conn = open_db(&path).unwrap();
            conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
            assert!(migrate(&conn), "fixture P10.32-e : migrations complètes");
            pec_semer_troue(&conn);
        }
        let st = ds_file_state(&path);
        let au = pcr_admin();
        let (s, plan) = pcr_plan(&st, &au).await;
        assert_eq!(s, 200, "{tag} : plan servi : {plan}");
        let jeton = plan["token"].as_str().expect("jeton servi").to_string();
        let b = open_db(&path).unwrap();
        b.execute_batch("BEGIN IMMEDIATE").unwrap();
        PCR_ECRITURE_CONCURRENTE.with(|x| *x.borrow_mut() = Some((b, PEI_ECHANGE)));
        with_write(&st, &au, |c| c.busy_handler(Some(pcr_valider_l_ecriture_concurrente)).unwrap());
        let (statut, corps) = pcr_apply(&st, &au, &jeton).await;
        with_write(&st, &au, |c| c.busy_timeout(std::time::Duration::from_secs(5)).unwrap());
        let pas_jouee = PCR_ECRITURE_CONCURRENTE.with(|x| x.borrow_mut().take().is_some());
        assert!(!pas_jouee, "{tag} : instrument — le gestionnaire d'occupation de la route n'a pas été appelé");
        let attendu = pei_phrase(
            &jeton,
            &pei_empreinte_des_ids(&PEI_IDS_CONFIRMES),
            &pei_empreinte_des_ids(&PEI_IDS_ATTEINTS),
        );
        assert_eq!(statut, 409, "{tag} : décision servie en 409 : {corps}");
        assert_eq!(corps, json!({ "ok": false, "refusal": "scope_changed", "message": attendu }), "{tag} : corps entier");
        assert_eq!(pcr_events_servis(&st, &au), 8, "{tag} : rien supprimé (six lignes et deux neuves)");
        assert_eq!(with_write(&st, &au, |c| pcr_registre(c)), 0, "{tag} : rien inscrit au registre");
    }

    /// CHEMIN NOMINAL ET COÛT : simulation seule, un parcours hors transaction de N identifiants ; purge confirmée, un
    /// parcours à la re-simulation (hors transaction) et un dans la transaction d'exécution, N identifiants chacun.
    #[test]
    fn pei_chemin_nominal_et_cout_des_parcours() {
        let c = test_db();
        pec_semer_troue(&c);
        let registre = pcr_registre(&c);
        let _ = crate::purge::temoin_des_parcours_d_identifiants::relever();
        let plan = purge_plan(&c, pcr_scope()).expect("plan nominal");
        assert_eq!(
            crate::purge::temoin_des_parcours_d_identifiants::relever(),
            (1, 0, 6),
            "simulation : un parcours, hors transaction, six identifiants"
        );
        let jeton = plan.digest().to_string();
        let recu = purge_confirm_and_apply(&c, pcr_scope(), &jeton, "t", "témoin P10.32-e").expect("purge nominale");
        assert_eq!(
            crate::purge::temoin_des_parcours_d_identifiants::relever(),
            (1, 1, 12),
            "purge confirmée : re-simulation hors transaction, puis un parcours dans la transaction d'exécution"
        );
        assert_eq!(recu.rows_deleted, 6, "six lignes supprimées");
        assert_eq!(recu.digest, jeton, "reçu au jeton du plan");
        assert_eq!(pec_ids(&c), Vec::<i64>::new(), "le périmètre est vide");
        assert_eq!(pcr_registre(&c), registre + 1, "une inscription au registre");
    }

    /// L'EMPREINTE dépend de chaque identifiant et de l'ordre croissant, fixé par la requête.
    #[test]
    fn pei_empreinte_de_chaque_identifiant_dans_l_ordre() {
        let c = test_db();
        pec_semer_troue(&c);
        let lire = |c: &Connection, bornes| {
            crate::purge::empreinte_des_identifiants_pour_temoin(c, &pcr_scope(), bornes).expect("empreinte lue").0
        };
        assert_eq!(lire(&c, (10, 60)), pei_empreinte_des_ids(&PEI_IDS_CONFIRMES), "identifiants croissants");
        c.execute_batch("PRAGMA reverse_unordered_selects=ON").unwrap();
        assert_eq!(
            lire(&c, (10, 60)),
            pei_empreinte_des_ids(&PEI_IDS_CONFIRMES),
            "ordre fixé par la requête, même quand le moteur renverse les parcours non ordonnés"
        );
        c.execute_batch("PRAGMA reverse_unordered_selects=OFF").unwrap();
        assert_ne!(
            pei_empreinte_des_ids(&PEI_IDS_CONFIRMES),
            pei_empreinte_des_ids(&[60, 50, 40, 30, 20, 10]),
            "instrument : l'ordre change l'empreinte recalculée"
        );
        // Un seul identifiant change (30 -> 35) : compte, bornes, ventilation et ts égaux.
        c.execute_batch("UPDATE event SET id=35 WHERE id=30").unwrap();
        assert_eq!(lire(&c, (10, 60)), pei_empreinte_des_ids(&[10, 20, 35, 40, 50, 60]), "identifiant changé");
        assert_ne!(lire(&c, (10, 60)), pei_empreinte_des_ids(&PEI_IDS_CONFIRMES), "l'empreinte a changé");
        // Périmètre vide : le domaine seul.
        let vide = test_db();
        assert_eq!(lire(&vide, (0, 0)), pei_empreinte_des_ids(&[]), "périmètre vide");
    }

    /// LE PARCOURS se fait sur la clé primaire, sans B-arbre temporaire : plan de la requête exécutée, pour un
    /// périmètre par environnement et pour un périmètre par source sur une fenêtre étroite (que l'index
    /// `idx_event_src_ts` servirait, au prix d'un tri sur `id`, si la requête laissait le planificateur choisir).
    #[test]
    fn pei_parcours_sur_la_cle_primaire_sans_trieur() {
        let c = test_db();
        pec_semer_troue(&c);
        let par_source =
            purge_scope_from_args(&[("source".to_string(), "flux-a".to_string())], "1001", "1001", now()).unwrap();
        for (quoi, scope, bornes) in [("environnement", pcr_scope(), (10, 60)), ("source et fenêtre étroite", par_source, (20, 20))] {
            let (_, sql, liaisons) =
                crate::purge::empreinte_des_identifiants_pour_temoin(&c, &scope, bornes).expect("empreinte lue");
            let mut st = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let plan: Vec<String> = st
                .query_map(rusqlite::params_from_iter(liaisons.iter()), |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<String>, _>>()
                .unwrap();
            assert!(
                plan.iter().any(|l| l.starts_with("SEARCH event USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)")),
                "{quoi} : parcours de la clé primaire sur la plage : {plan:?}"
            );
            assert!(!plan.iter().any(|l| l.contains("TEMP B-TREE")), "{quoi} : aucun trieur : {plan:?}");
        }
    }

    /// MÉMOIRE, dans un sous-processus seul : pic ajouté par l'empreinte sur un périmètre large fabriqué, comparé à un
    /// parcours des mêmes lignes qui trie (contrôle positif de l'instrument).
    #[test]
    fn pei_memoire_bornee_sur_un_perimetre_large() {
        const ENFANT: &str = "PEI_ENFANT_MEMOIRE";
        const LIGNES: i64 = 200_000;
        if std::env::var(ENFANT).is_ok() {
            let c = test_db();
            c.execute_batch("PRAGMA temp_store=MEMORY").unwrap();
            let declencheurs: Vec<String> = {
                let mut st = c.prepare("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='event'").unwrap();
                let v = st.query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<String>, _>>().unwrap();
                v
            };
            for d in &declencheurs {
                c.execute_batch(&format!("DROP TRIGGER \"{d}\"")).unwrap();
            }
            c.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?1) \
                 INSERT INTO event(id,ts,source,category,severity,message,host,env_id,origin,engagement_id) \
                 SELECT i, 1000 + (i*7919) % 100000, 'flux-' || (i % 3), 'test', 1, '', 'h1', \
                        CASE WHEN i % 4 = 0 THEN 'staging' ELSE 'prod' END, '', '' FROM n",
                params![LIGNES],
            )
            .unwrap();
            let scope = purge_scope_from_args(&[("env".to_string(), "prod".to_string())], "0", "200000", now()).unwrap();
            let bornes: (i64, i64) = c
                .query_row("SELECT MIN(id), MAX(id) FROM event WHERE env_id='prod' AND origin=''", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap();
            let perimetre: i64 =
                c.query_row("SELECT COUNT(*) FROM event WHERE env_id='prod' AND origin=''", [], |r| r.get(0)).unwrap();
            let _ = crate::purge::temoin_des_parcours_d_identifiants::relever();
            // SAFETY : fonctions de statut de SQLite, sans pointeur ; la remise du pic est de processus.
            let avant = unsafe {
                rusqlite::ffi::sqlite3_memory_highwater(1);
                rusqlite::ffi::sqlite3_memory_used()
            };
            let (_, sql, liaisons) =
                crate::purge::empreinte_des_identifiants_pour_temoin(&c, &scope, bornes).expect("empreinte lue");
            let delta_empreinte = unsafe { rusqlite::ffi::sqlite3_memory_highwater(0) } - avant;
            let (_, _, lus) = crate::purge::temoin_des_parcours_d_identifiants::relever();
            // Contrôle positif : le même parcours, trié sur une expression de `ts` qu'aucun index ne sert (un B-arbre
            // temporaire en mémoire).
            let tri = sql.replace("ORDER BY event.id", "ORDER BY -event.ts, event.id");
            assert_ne!(tri, sql, "instrument : la requête de contrôle trie");
            let avant_tri = unsafe {
                rusqlite::ffi::sqlite3_memory_highwater(1);
                rusqlite::ffi::sqlite3_memory_used()
            };
            let mut n_tri = 0_i64;
            {
                let mut st = c.prepare(&tri).unwrap();
                let mut lignes = st.query(rusqlite::params_from_iter(liaisons.iter())).unwrap();
                while lignes.next().unwrap().is_some() {
                    n_tri += 1;
                }
            }
            let delta_tri = unsafe { rusqlite::ffi::sqlite3_memory_highwater(0) } - avant_tri;
            println!("PEI-MESURE: lignes={LIGNES} perimetre={perimetre} lus={lus} delta_empreinte={delta_empreinte} delta_tri={delta_tri}");
            assert_eq!(lus as i64, perimetre, "l'empreinte lit chaque ligne du périmètre");
            assert_eq!(n_tri, perimetre, "instrument : le contrôle lit les mêmes lignes");
            assert!(delta_tri > 1 << 20, "instrument : un parcours qui trie se voit au pic (delta_tri={delta_tri})");
            assert!(delta_empreinte < 256 << 10, "pic ajouté par l'empreinte sous 256 Kio : {delta_empreinte} octets");
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::purge_ensemble_des_identifiants_relu_dans_la_transaction::pei_memoire_bornee_sur_un_perimetre_large",
            ])
            .env(ENFANT, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert!(stdout.contains("PEI-MESURE: lignes=200000 perimetre=150000 lus=150000"), "mesure de l'enfant : {stdout}\n{stderr}");
        assert_eq!(sortie.status.code(), Some(0), "l'enfant sort en 0 : {stdout}\n{stderr}");
        if let Some(ligne) = stdout.lines().find(|l| l.contains("PEI-MESURE:")) {
            println!("{ligne}");
        }
    }

    /// LA VENTILATION PRÉPARÉE : lignes du périmètre par source, triées ; périmètre vide ; sources au nom hostile.
    #[test]
    fn pei_ventilation_preparee_par_source() {
        let c = test_db();
        let hostiles = ["x'); DROP TABLE event;--", "a:1,b"];
        for (source, n) in [("flux-c", 1), ("flux-a", 3), ("flux-b", 2), (hostiles[0], 2), (hostiles[1], 1)] {
            for _ in 0..n {
                pcr_ins(&c, 1_000, source);
            }
        }
        // Hors périmètre : autre environnement, et ts hors fenêtre.
        c.execute_batch(
            "INSERT INTO event(ts,source,category,severity,message,host,env_id,origin,engagement_id) \
               VALUES(1000,'flux-a','test',1,'x','h1','staging','',''), (5000,'flux-b','test',1,'x','h1','prod','','');",
        )
        .unwrap();
        let plan = purge_plan(&c, pcr_scope()).expect("plan");
        let attendue: Vec<(String, i64)> = vec![
            ("a:1,b".into(), 1),
            ("flux-a".into(), 3),
            ("flux-b".into(), 2),
            ("flux-c".into(), 1),
            ("x'); DROP TABLE event;--".into(), 2),
        ];
        assert_eq!(plan.per_source(), attendue.as_slice(), "ventilation : lignes du périmètre par source, triées");
        assert_eq!(plan.rows(), 9, "compte du périmètre");
        let json = purge_plan_json(&plan);
        assert_eq!(json["per_source"][4], json!({ "source": hostiles[0], "rows": 2 }), "nom hostile rendu tel quel");
        let tables: i64 = c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name='event'", [], |r| r.get(0)).unwrap();
        assert_eq!(tables, 1, "la table `event` est intacte");
        // Périmètre vide.
        let vide = test_db();
        let plan = purge_plan(&vide, pcr_scope()).expect("plan d'un périmètre vide");
        assert!(plan.per_source().is_empty(), "périmètre vide : aucune source");
        assert_eq!(plan.rows(), 0, "périmètre vide : aucune ligne");
    }

    /// Autorisateur : refuse la PREMIÈRE instruction préparée dont la première action après `SELECT` est la lecture de
    /// `event.<colonne>` ; autorise tout le reste. Rend le drapeau « refus posé ».
    fn pei_refuser_la_preparation(c: &Connection, colonne: &'static str) -> std::sync::Arc<std::sync::atomic::AtomicU8> {
        use std::sync::atomic::{AtomicU8, Ordering};
        // 0 = rien, 1 = juste après un SELECT, 2 = refus posé.
        let etat = std::sync::Arc::new(AtomicU8::new(0));
        let e = etat.clone();
        c.authorizer(Some(move |ctx: AuthContext<'_>| {
            if e.load(Ordering::Relaxed) == 2 {
                return Authorization::Allow;
            }
            match ctx.action {
                AuthAction::Select => {
                    e.store(1, Ordering::Relaxed);
                    Authorization::Allow
                }
                AuthAction::Read { table_name: "event", column_name } if e.load(Ordering::Relaxed) == 1 && column_name == colonne => {
                    e.store(2, Ordering::Relaxed);
                    Authorization::Deny
                }
                _ => {
                    e.store(0, Ordering::Relaxed);
                    Authorization::Allow
                }
            }
        }));
        etat
    }

    /// LES ÉTAPES DE PRÉPARATION, dans la transaction : la ventilation (`event.source` lue d'abord) et l'empreinte
    /// (`event.id` lue d'abord, après l'agrégat qui commence par `COUNT(*)`) refusent en `db` sous leur libellé de
    /// préparation ; rien supprimé ni inscrit.
    #[test]
    fn pei_preparation_refusee_dans_la_transaction_nommee() {
        for (colonne, libelle, libelle_de_ligne) in [
            ("source", "(ventilation par source : ", "(ligne de la ventilation par source : "),
            ("id", "(empreinte des identifiants : ", "(ligne de l'empreinte des identifiants : "),
        ] {
            let c = pcr_base();
            let avant = (pcr_events(&c), pcr_registre(&c));
            let (confirme, _) = pcr_confirmer(&c);
            let etat = pei_refuser_la_preparation(&c, colonne);
            let r = purge_apply(&c, confirme);
            c.authorizer::<fn(AuthContext<'_>) -> Authorization>(None);
            assert_eq!(etat.load(std::sync::atomic::Ordering::Relaxed), 2, "{colonne} : instrument — le refus a été posé");
            let e = r.err().unwrap_or_else(|| panic!("{colonne} : préparation refusée, l'exécution aboutit"));
            let m = e.to_string();
            assert_eq!(purge_refusal_code(&e), "db", "{colonne} : {m}");
            assert!(m.contains("ensemble confirmé NON RELU"), "{colonne} : la relecture est nommée : {m}");
            assert!(m.contains(libelle), "{colonne} : libellé de préparation `{libelle}` : {m}");
            assert!(!m.contains(libelle_de_ligne), "{colonne} : pas le libellé de la ligne : {m}");
            assert!(m.contains(&format!("access to event.{colonne} is prohibited")), "{colonne} : la cause du moteur est rendue : {m}");
            assert_eq!((pcr_events(&c), pcr_registre(&c)), avant, "{colonne} : rien supprimé ni inscrit");
        }
    }

    /// AU PLAN : préparation refusée -> `db` (ventilation et empreinte) ; ligne de l'empreinte interrompue ->
    /// `plan_row_unread` sur le site de l'empreinte.
    #[test]
    fn pei_plan_garde_ses_codes_pour_l_empreinte() {
        for colonne in ["source", "id"] {
            let c = pcr_base();
            let etat = pei_refuser_la_preparation(&c, colonne);
            let r = purge_plan(&c, pcr_scope());
            c.authorizer::<fn(AuthContext<'_>) -> Authorization>(None);
            assert_eq!(etat.load(std::sync::atomic::Ordering::Relaxed), 2, "{colonne} : instrument — le refus a été posé");
            let e = r.err().unwrap_or_else(|| panic!("{colonne} : préparation refusée, le plan est rendu"));
            assert_eq!(purge_refusal_code(&e), "db", "{colonne} : {e}");
        }
        let c = pcr_base();
        let total = pcr_compter_instructions(&c, |c| {
            purge_plan(c, pcr_scope()).expect("plan nominal sous rappel inerte");
        });
        let mut sites = std::collections::BTreeSet::<&'static str>::new();
        for cible in 1..=total {
            pcr_interrompre_a(&c, cible);
            let r = purge_plan(&c, pcr_scope());
            c.progress_handler(0, None::<fn() -> bool>);
            if let Err(PurgeRefusal::PlanRowUnread { site, cause }) = &r {
                assert!(cause.contains("interrupted"), "cause du moteur : {cause}");
                sites.insert(*site);
            }
        }
        assert!(sites.contains("l'empreinte des identifiants (`purge_plan`)"), "ligne de l'empreinte frappée : {sites:?}");
    }

    /// MÊMES IDENTIFIANTS, UNE AUTRE COMPOSANTE (`P10.32-e`, reprise) : sur la base trouée, une écriture validée pendant
    /// l'attente du `BEGIN IMMEDIATE` réécrit le `ts` ou la source d'une ligne du périmètre sans faire entrer ni sortir
    /// de ligne. L'empreinte des identifiants relue est celle de la confirmation ; seule la borne basse de `ts`, la borne
    /// haute de `ts` ou la ventilation diffère. Aucun écrivain du démon ne réécrit le `ts` ni la source d'un événement
    /// (les `UPDATE event` de l'enrichissement touchent `fields`, `src_ip`, `dst_ip`) : ces témoins tiennent les trois
    /// composantes contre un écrivain futur ou une édition directe de la base.
    const PEI_TS_BAS_REECRIT: &str = "UPDATE event SET ts=999 WHERE id=10;";
    const PEI_TS_HAUT_REECRIT: &str = "UPDATE event SET ts=1006 WHERE id=60;";
    const PEI_SOURCE_REECRITE: &str = "UPDATE event SET source='flux-b' WHERE id=30;";

    /// Exige `scope_changed` à identifiants égaux : `ids_confirmed` et `ids_read` égales à l'empreinte recalculée ICI des
    /// six identifiants d'avant, la phrase servie le dit ; rien supprimé, rien inscrit ; la mesure atteinte est
    /// `attendue` (une seule composante diffère de la confirmée).
    fn pei_exiger_le_refus_a_identifiants_egaux(tag: &str, sql: &'static str, attendue: (i64, i64, i64, i64, i64, i64, &str)) {
        let (r, jeton, avant, confirmee, a, _p) = pec_executer_pendant_l_attente_du_verrou(tag, pec_semer_troue, sql);
        assert_eq!(
            confirmee,
            (6, 10, 60, 210, 1_000, 1_005, "flux-a:3,flux-b:3".to_string()),
            "{tag} : instrument — mesure confirmée de la base à identifiants troués"
        );
        assert_eq!(avant.0, PEI_IDS_CONFIRMES.to_vec(), "{tag} : instrument — identifiants confirmés");
        let empreinte = pei_empreinte_des_ids(&PEI_IDS_CONFIRMES);
        match &r {
            Err(e @ PurgeRefusal::ScopeChanged { token, ids_confirmed, ids_read, rows }) => {
                assert_eq!(token, &jeton, "{tag} : `token` est le jeton confirmé");
                assert_eq!(ids_confirmed, &empreinte, "{tag} : `ids_confirmed`");
                assert_eq!(ids_read, &empreinte, "{tag} : `ids_read` : mêmes identifiants");
                assert_eq!(*rows, 6, "{tag} : `rows`");
                let m = e.to_string();
                assert!(
                    m.contains(&format!("confirmée {empreinte}, relue {empreinte} ; égales, ce sont les mêmes lignes")),
                    "{tag} : la phrase dit les deux empreintes égales : {m}"
                );
            }
            Err(e) => panic!("{tag} : refus `{}` : {e}", purge_refusal_code(e)),
            Ok(recu) => panic!(
                "{tag} : la purge passe sur un périmètre dont une composante a changé depuis la confirmation — {} ligne(s) \
                 détruite(s), registre {} -> {}",
                recu.rows_deleted,
                avant.1,
                pcr_registre(&a)
            ),
        }
        assert_eq!(pec_ids(&a), PEI_IDS_CONFIRMES.to_vec(), "{tag} : rien supprimé");
        assert_eq!(pcr_registre(&a), avant.1, "{tag} : rien inscrit au registre");
        assert_eq!(pei_ids_atteints(&a), PEI_IDS_CONFIRMES.to_vec(), "{tag} : instrument — mêmes identifiants atteints");
        let attendue = (attendue.0, attendue.1, attendue.2, attendue.3, attendue.4, attendue.5, attendue.6.to_string());
        assert_eq!(pec_mesure_atteinte(&a), attendue, "{tag} : instrument — une seule composante diffère de la confirmée");
    }

    /// Seule la BORNE BASSE DE `ts` diffère (ligne 10 réécrite à ts 999).
    #[test]
    fn pei_borne_basse_ts_reecrite_a_identifiants_egaux_refuse_l_execution() {
        pei_exiger_le_refus_a_identifiants_egaux(
            "pei-ts-bas",
            PEI_TS_BAS_REECRIT,
            (6, 10, 60, 210, 999, 1_005, "flux-a:3,flux-b:3"),
        );
    }

    /// Seule la BORNE HAUTE DE `ts` diffère (ligne 60 réécrite à ts 1006).
    #[test]
    fn pei_borne_haute_ts_reecrite_a_identifiants_egaux_refuse_l_execution() {
        pei_exiger_le_refus_a_identifiants_egaux(
            "pei-ts-haut",
            PEI_TS_HAUT_REECRIT,
            (6, 10, 60, 210, 1_000, 1_006, "flux-a:3,flux-b:3"),
        );
    }

    /// Seule la VENTILATION diffère (ligne 30 passée de `flux-a` à `flux-b`).
    #[test]
    fn pei_source_reecrite_a_identifiants_egaux_refuse_l_execution() {
        pei_exiger_le_refus_a_identifiants_egaux(
            "pei-source",
            PEI_SOURCE_REECRITE,
            (6, 10, 60, 210, 1_000, 1_005, "flux-a:2,flux-b:4"),
        );
    }

    /// LA SIMULATION RENDUE À L'HUMAIN ne parcourt pas les identifiants : `purge_simulation`, la route
    /// `/api/purge/plan` et la CLI sans `--confirm` rendent le plan et le jeton de `purge_plan` avec zéro parcours ; le
    /// plan de `purge_simulation` n'est pas confirmable (refus `db` qui le nomme), même au bon jeton.
    #[tokio::test]
    async fn pei_simulation_rendue_sans_parcours_des_identifiants() {
        let releve = crate::purge::temoin_des_parcours_d_identifiants::relever;
        let c = test_db();
        pec_semer_troue(&c);
        let _ = releve();
        let jeton = purge_plan(&c, pcr_scope()).expect("plan confirmable").digest().to_string();
        assert_eq!(releve(), (1, 0, 6), "instrument : `purge_plan` parcourt les six identifiants");
        let simulation = purge_simulation(&c, pcr_scope()).expect("simulation rendue");
        assert_eq!(releve(), (0, 0, 0), "`purge_simulation` : aucun parcours des identifiants");
        assert_eq!(simulation.digest(), jeton, "même jeton que le plan confirmable");
        assert_eq!(simulation.rows(), 6, "même compte");
        let refus = simulation.confirm(&jeton, "t", "témoin P10.32-e").err().expect("plan de simulation confirmé");
        assert_eq!(purge_refusal_code(&refus), "db", "{refus}");
        assert!(refus.to_string().contains("`purge_simulation`) : non confirmable"), "le refus se nomme : {refus}");
        assert_eq!(releve(), (0, 0, 0), "le refus de confirmation ne parcourt rien");

        let s = crate::purge::purge_cli_sur(&c, pcr_scope(), None, "", "cli:t", true);
        assert_eq!(s.code, 0, "CLI sans `--confirm` : plan rendu : {}", s.stderr);
        let plan_cli: Value = serde_json::from_str(&s.stdout).expect("plan JSON de la CLI");
        assert_eq!(plan_cli["token"], json!(jeton), "CLI : jeton du plan");
        assert_eq!(releve(), (0, 0, 0), "CLI sans `--confirm` : aucun parcours des identifiants");

        let _ouverte = porte_de_purge_de_temoin::ouvrir();
        let path = ff_tmp_path("pei-simulation-route");
        {
            let conn = open_db(&path).unwrap();
            conn.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
            assert!(migrate(&conn), "fixture P10.32-e : migrations complètes");
            pec_semer_troue(&conn);
        }
        let st = ds_file_state(&path);
        let au = pcr_admin();
        let _ = releve();
        let (statut, plan) = pcr_plan(&st, &au).await;
        assert_eq!(statut, 200, "route : plan servi : {plan}");
        assert_eq!(plan["token"], json!(jeton), "route : jeton du plan");
        assert_eq!(releve(), (0, 0, 0), "route `/api/purge/plan` : aucun parcours des identifiants");
    }
}
