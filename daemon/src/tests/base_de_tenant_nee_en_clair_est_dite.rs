// `P10.33-p` — UNE BASE DE TENANT NÉE EN CLAIR, SANS CLÉ POUR CE TENANT, SE DIT À SON OUVERTURE
// ================================================================================================
// LE DÉFAUT, MESURÉ SUR 0b9ab116 par le premier témoin de ce fichier : en mode multi-tenant, une base de
// tenant provisionnée sans référence de clé (`key_ref` vide, ou `env:` d'une variable absente) s'ouvre
// par `open_keyed`, qui ne passe pas par l'aveu de la porte ; ouverte par `chemin_ouvert_lu`, elle ne
// portait AUCUN événement « BASE EN CLAIR SUR LE DISQUE », et aucune ligne de journal ne partait. Le
// levier `PLUME_DB_EN_CLAIR_ASSUME` n'y faisait rien : il n'y avait aucun aveu à taire.
//
// CE QUI EST TENU ICI : l'aveu part à l'ouverture de la base du tenant (cache des écrivains manqué), avant
// toute requête, et l'ouverture réussit (jamais de refus) ; une rafale de requêtes ne relit pas l'en-tête ;
// même heure -> pas de second événement, heure suivante -> un de plus, la ligne de journal une fois par
// processus et par tenant (instant injecté, aucune horloge murale) ; le levier posé (configuration
// injectée, puis environnement par le chemin réel) tait l'aveu ; une base de tenant chiffrée ne dit rien
// et n'est pas lue ; une lecture qui n'établit rien ne dit rien ; le tenant est nommé par son identifiant
// de catalogue assaini, sans chemin ni clé ; la base `default` (celle du processus) n'est pas dite deux
// fois. Le mode mono-tenant est tenu par `base_deja_nee_en_clair_est_dite.rs`, inchangé.
//
// MUTANTS JOUÉS (variable `VERIF_MUT` sous `cfg!(test)`, retirés du source avant l'indexation), chacun
// rouge seul : `CR3_AVEU_RETIRE`, `CR3_LEVIER_IGNORE`, `CR3_REFUS`, `CR3_DEDUP_RETIREE`, `CR3_DIFFERE`
// (l'aveu au passage suivant, écrivain au cache), `CR3_RELU_A_CHAQUE`, `CR3_JOURNAL_CHAQUE`,
// `CR3_DEFAUT_NON_EXCLU`, `CR3_NOM_BRUT`, `CR3_CLE_IGNOREE`, `CR3_NON_ETABLI_PRIS_POUR_CLAIR`,
// `CR3_SANS_BORNE`, `CR3_BORNE_MUETTE` ; puis, en correction après vérification : `V14_ADAPT_CONF_VIDE`
// (l'adaptateur passe une table vide au lieu de `load_config()`) -> rouge sur ⑧ ; `V15_ADAPT_INSTANT_FIGE`
// (l'adaptateur d'un tenant passe 0 au lieu de `now()`) -> rouge sur ① ; `V15B_PORTE_INSTANT_FIGE` (même
// geste dans l'adaptateur de la base du processus) -> rouge sur ⑨ ; `V13_JOURNAL_MUET` (plus d'`eprintln!`
// pour un tenant) et `V13B_JOURNAL_PRINCIPAL_MUET` (idem pour la base du processus) -> rouges sur ⑩ ; et
// un écrivain prolongé (levier à 1 sous le verrou en écriture pendant 4 s) contre les témoins lecteurs
// sans le verrou -> rouges sous `cargo test`, verts une fois le verrou pris en lecture. Enfin
// `N23_JOURNAL_NOM_BRUT` (l'`eprintln!` d'un tenant reçoit l'identifiant brut au lieu de l'identifiant
// assaini) -> rouge sur ⑪ seul.
//
// OÙ VA L'ÉVÉNEMENT (choix, pas un reste) : dans la base du tenant, la seule connexion que l'ouverture tient
// sans contention ; la ligne de journal va au journal du démon, jugée sur la sortie d'erreur d'un enfant (⑩).
mod base_de_tenant_nee_en_clair_est_dite {
    use super::*;

    const CR3_MOTIF: &str = "BASE EN CLAIR SUR LE DISQUE%";
    /// Un instant au début d'une heure pleine (multiple de 3600), pour que `+3599` reste dans la même heure.
    const CR3_T0: i64 = 1_800_000_000;
    const CR3_CLE: &str = "cle-de-temoin-cr3-tenant-chiffre";

    fn cr3_conf(paires: &[(&str, &str)]) -> HashMap<String, String> {
        paires.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// Les aveux d'une base, comptés par une connexion À PART (jamais par le cache des écrivains, dont un
    /// passage ferait lui-même partie de ce qui est jugé), filtrés sur le tenant nommé.
    fn cr3_aveux(chemin: &str, cle: Option<&str>, tenant: &str) -> i64 {
        let c = open_db_keyed(chemin, cle).expect("lecture de contrôle");
        c.query_row(
            "SELECT COUNT(*) FROM event WHERE message LIKE ?1 AND source='plume-config' AND category='health' \
             AND json_extract(fields,'$.tenant')=?2",
            params![CR3_MOTIF, tenant],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// L'instant et la clé de déduplication de l'aveu d'un tenant, lus par une connexion à part.
    fn cr3_instant_de_l_aveu(chemin: &str, cle: Option<&str>, tenant: &str) -> (i64, String) {
        let c = open_db_keyed(chemin, cle).expect("lecture de contrôle");
        c.query_row(
            "SELECT ts, dedup FROM event WHERE message LIKE ?1 AND json_extract(fields,'$.tenant')=?2",
            params![CR3_MOTIF, tenant],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("un aveu daté")
    }

    /// Une plateforme en mode 1 et un tenant provisionné ; rend son chemin.
    fn cr3_tenant(st: &AppState, dir: &crate::tmp_possede::TmpPossede, tenant: &str, key_ref: &str) -> String {
        let chemin = String::from(&*dir.sous(&format!("{tenant}.db")));
        assert!(tenant_provision(&st.tenants, tenant, tenant, &chemin, key_ref).is_ok(), "fixture : {tenant} provisionné");
        chemin
    }

    /// Une base de tenant EN CLAIR préparée hors du gestionnaire, pour le cœur injectable.
    fn cr3_base_claire(dir: &crate::tmp_possede::TmpPossede, nom: &str) -> (String, crate::db_open::PreparedDb) {
        let chemin = String::from(&*dir.sous(nom));
        let conn = crate::db_open::PreparedDb::open_keyed(&chemin, None).expect("base en clair préparée");
        (chemin, conn)
    }

    const CR3_AMBIANCE_DECLAREE: &str =
        "la configuration ambiante déclare le clair voulu : l'aveu d'un tenant n'a PAS été exercé ici.";

    // ── ① À L'OUVERTURE, SANS REQUÊTE, SANS REFUS ; UNE RAFALE NE RELIT PAS L'EN-TÊTE ─────────────

    #[test]
    fn cr3_une_base_de_tenant_en_clair_est_dite_a_son_ouverture_et_une_rafale_ne_relit_pas_l_en_tete() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if base_en_clair_declaree(&load_config()) {
            crate::tests::canal_de_refus::refuser_de_conclure(module_path!(), "cr3_une_base_de_tenant_en_clair_est_dite_a_son_ouverture_et_une_rafale_ne_relit_pas_l_en_tete", CR3_AMBIANCE_DECLAREE);
            return;
        }
        let (st, dir) = mk_mode1_state();
        let t = "cr3-ouverture";
        let chemin = cr3_tenant(&st, &dir, t, "");
        assert_eq!(cr3_aveux(&chemin, None, t), 0, "contrôle : rien n'est dit avant l'ouverture de la base");
        assert_eq!(lectures_d_en_tete_du_tenant(t), 0, "contrôle : aucun en-tête lu avant l'ouverture");

        let avant = now();
        let servi = st.tenants.chemin_ouvert_lu(t).expect("catalogue lu");
        let apres = now();
        assert!(matches!(&servi, OuvertureDuTenant::Servie(p) if *p == chemin),
            "une base de tenant en clair s'ouvre comme avant, JAMAIS refusée : {servi:?}");
        assert_eq!(cr3_aveux(&chemin, None, t), 1,
            "l'aveu doit être dans la base dès son ouverture, avant toute requête");
        assert_eq!(lectures_d_en_tete_du_tenant(t), 1, "une lecture d'en-tête pour cette ouverture");
        // L'INSTANT posé par le chemin réel : celui de l'ouverture, et la tranche de déduplication est son heure
        // (un instant figé daterait l'aveu de 1970 et le tiendrait dans une seule tranche pour toujours).
        let (ts, dedup) = cr3_instant_de_l_aveu(&chemin, None, t);
        assert!(avant <= ts && ts <= apres, "l'aveu est daté de l'ouverture : {avant} <= {ts} <= {apres}");
        assert!(dedup.ends_with(&format!("\u{1}plume-base-en-clair-sans-cle-tenant-{t}-{}", ts / 3600)),
            "la déduplication suit l'heure de l'ouverture : {dedup:?}");

        // L'ouverture n'a rien changé hors de l'aveu : la base s'écrit et se lit.
        let h = match st.tenants.handle_ouverte_lu(t).expect("catalogue lu") {
            OuvertureDuTenant::Servie(h) => h,
            autre => panic!("écrivain du tenant attendu, obtenu {:?}", autre.map(|_| ())),
        };
        h.lock()
            .execute("INSERT INTO event(ts,source,message) VALUES(?1,'cr3src','cr3-ligne')", params![now()])
            .expect("la base du tenant s'écrit");

        for _ in 0..40 {
            assert!(matches!(st.tenants.chemin_ouvert_lu(t), Ok(OuvertureDuTenant::Servie(_))));
            assert!(matches!(st.tenants.handle_ouverte_lu(t), Ok(OuvertureDuTenant::Servie(_))));
            let lu = run_query(&chemin, "SELECT COUNT(*) AS n FROM event WHERE source='cr3src'").expect("lecture");
            assert_eq!(lu["rows"][0][0].as_i64(), Some(1));
        }
        assert_eq!(lectures_d_en_tete_du_tenant(t), 1, "une rafale de requêtes ne relit JAMAIS l'en-tête");
        assert_eq!(cr3_aveux(&chemin, None, t), 1, "et n'ajoute aucun aveu");
    }

    // ── ② L'INSTANT : MÊME HEURE, HEURE SUIVANTE, JOURNAL UNE FOIS PAR PROCESSUS ET PAR TENANT ────

    #[test]
    fn cr3_meme_heure_un_seul_evenement_heure_suivante_un_de_plus_et_le_journal_une_fois_par_tenant() {
        // `cfg()` lit l'environnement AVANT la configuration injectée, et un témoin voisin y pose le levier sous le
        // verrou en écriture : lecteur, sinon rouge sous `cargo test` (threads).
        let _env = VERROU_ENV_PROCESSUS.read();
        let _tmp = crate::tmp_possede::TmpPossede::neuf("cr3-heure");
        let (chemin, conn) = cr3_base_claire(&_tmp, "cr3-heure.db");
        let conf = cr3_conf(&[]);
        let t = "cr3-heure";
        let oui = |journal, evenement| AveuDuTenant { journal, evenement };

        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, false, &conf, CR3_T0), oui(true, true),
            "premier constat : la ligne de journal ET l'événement");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, false, &conf, CR3_T0 + 60), oui(false, false),
            "second constat dans la même heure : ni ligne ni second événement");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, false, &conf, CR3_T0 + 3599), oui(false, false),
            "dernière seconde de la même heure : rien");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, false, &conf, CR3_T0 + 3600), oui(false, true),
            "heure suivante : un événement de plus, et la ligne de journal ne repart pas");
        drop(conn);
        assert_eq!(cr3_aveux(&chemin, None, t), 2, "deux heures, deux événements");

        // Réouverte dans le même processus : l'événement suit l'heure, la ligne ne repart pas.
        let conn = crate::db_open::PreparedDb::open_keyed(&chemin, None).expect("réouverture");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, false, &conf, CR3_T0 + 7200), oui(false, true));

        // Un AUTRE tenant, sur sa base : sa ligne part, une fois.
        let (_, autre) = cr3_base_claire(&_tmp, "cr3-heure-b.db");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&autre, "cr3-heure-b", false, &conf, CR3_T0), oui(true, true));
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&autre, "cr3-heure-b", false, &conf, CR3_T0 + 3600), oui(false, true));
    }

    #[test]
    fn cr3_le_memo_du_journal_est_borne_et_ne_tait_jamais_un_tenant_neuf() {
        let mut memo = std::collections::HashSet::new();
        assert!(premiere_fois_pour_ce_tenant(&mut memo, "cr3-m"), "première fois : la ligne part");
        assert!(!premiere_fois_pour_ce_tenant(&mut memo, "cr3-m"), "seconde fois : rien");
        for i in 0..TENANTS_EN_CLAIR_JOURNALISES_MAX * 2 {
            let _ = premiere_fois_pour_ce_tenant(&mut memo, &format!("cr3-borne-{i}"));
        }
        assert_eq!(memo.len(), TENANTS_EN_CLAIR_JOURNALISES_MAX, "le mémo ne dépasse pas sa borne");
        assert!(premiere_fois_pour_ce_tenant(&mut memo, "cr3-au-dela"), "à la borne, un tenant neuf est DIT");
        assert!(premiere_fois_pour_ce_tenant(&mut memo, "cr3-au-dela"), "et le reste : jamais tu faute de place");
    }

    // ── ③ LE LEVIER EXISTANT TAIT L'AVEU D'UN TENANT ──────────────────────────────────────────────

    #[test]
    fn cr3_le_levier_injecte_tait_l_aveu_d_un_tenant_sans_lire_l_en_tete() {
        // `cfg()` lit l'environnement AVANT la configuration injectée, et un témoin voisin y pose le levier sous le
        // verrou en écriture : lecteur, sinon rouge sous `cargo test` (threads).
        let _env = VERROU_ENV_PROCESSUS.read();
        let _tmp = crate::tmp_possede::TmpPossede::neuf("cr3-levier");
        let (chemin, conn) = cr3_base_claire(&_tmp, "cr3-levier.db");
        let t = "cr3-levier";
        for (i, oui) in ["1", "true", "YES", "on"].iter().enumerate() {
            let conf = cr3_conf(&[(CLE_DB_EN_CLAIR_ASSUME, oui)]);
            let ts = CR3_T0 + 3600 * i as i64;
            assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, false, &conf, ts), AveuDuTenant::default(),
                "déclaré par `{oui}` -> rien dit pour ce tenant");
        }
        assert_eq!(lectures_d_en_tete_du_tenant(t), 0, "levier posé : l'en-tête n'est pas lu");
        assert_eq!(cr3_aveux(&chemin, None, t), 0);
        let conf = cr3_conf(&[(CLE_DB_EN_CLAIR_ASSUME, "0")]);
        assert!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, false, &conf, CR3_T0).evenement,
            "`0` ne déclare rien -> aveu");
    }

    /// Le levier posé dans l'ENVIRONNEMENT, par le chemin réel d'ouverture d'un tenant.
    #[test]
    fn cr3_le_levier_de_l_environnement_tait_l_aveu_a_l_ouverture_reelle_d_un_tenant() {
        let _env = VERROU_ENV_PROCESSUS.write();
        let (st, dir) = mk_mode1_state();
        let t = "cr3-levier-env";
        let chemin = cr3_tenant(&st, &dir, t, "");
        {
            let _levier = ReglageBackupPose::neuf(CLE_DB_EN_CLAIR_ASSUME, "1");
            assert!(matches!(st.tenants.chemin_ouvert_lu(t), Ok(OuvertureDuTenant::Servie(_))), "ouverte, comme avant");
        }
        assert_eq!(cr3_aveux(&chemin, None, t), 0, "levier posé : l'ouverture du tenant ne dit rien");
        // Contre-épreuve sur un second tenant, levier retiré : l'ouverture parle.
        let t2 = "cr3-levier-env-b";
        let chemin2 = cr3_tenant(&st, &dir, t2, "");
        let _sans = ReglageBackupPose::retire(CLE_DB_EN_CLAIR_ASSUME);
        if base_en_clair_declaree(&load_config()) {
            crate::tests::canal_de_refus::refuser_de_conclure(
                module_path!(),
                "cr3_le_levier_de_l_environnement_tait_l_aveu_a_l_ouverture_reelle_d_un_tenant",
                "le fichier PLUME_CONFIG ambiant déclare le clair voulu : la contre-épreuve n'a PAS été exercée.",
            );
            return;
        }
        assert!(matches!(st.tenants.chemin_ouvert_lu(t2), Ok(OuvertureDuTenant::Servie(_))));
        assert_eq!(cr3_aveux(&chemin2, None, t2), 1, "contre-épreuve : levier retiré, l'ouverture parle");
    }

    // ── ④ UNE BASE DE TENANT CHIFFRÉE NE DIT RIEN, ET N'EST PAS LUE ───────────────────────────────

    #[test]
    fn cr3_une_base_de_tenant_chiffree_ne_dit_rien_et_son_en_tete_n_est_pas_lu() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let (st, dir) = mk_mode1_state();
        let t = "cr3-chiffre";
        let chemin = cr3_tenant(&st, &dir, t, &format!("literal:{CR3_CLE}"));
        assert_ne!(&std::fs::read(&chemin).unwrap()[..16], b"SQLite format 3\0", "fixture : base chiffrée");
        assert!(matches!(st.tenants.chemin_ouvert_lu(t), Ok(OuvertureDuTenant::Servie(_))), "ouverte");
        assert_eq!(cr3_aveux(&chemin, Some(CR3_CLE), t), 0, "base de tenant chiffrée : aucun aveu");
        assert_eq!(lectures_d_en_tete_du_tenant(t), 0, "clé appliquée : silence sans rien lire");
        let conn = crate::db_open::PreparedDb::open_keyed(&chemin, Some(CR3_CLE)).expect("ouverte avec sa clé");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&conn, t, true, &cr3_conf(&[]), CR3_T0), AveuDuTenant::default());
    }

    // ── ⑤ UNE LECTURE QUI N'ÉTABLIT RIEN NE FABRIQUE NI AVEU NI REFUS ─────────────────────────────

    #[test]
    fn cr3_une_lecture_qui_n_etablit_rien_ne_dit_rien() {
        // `cfg()` lit l'environnement AVANT la configuration injectée, et un témoin voisin y pose le levier sous le
        // verrou en écriture : lecteur, sinon rouge sous `cargo test` (threads).
        let _env = VERROU_ENV_PROCESSUS.read();
        let conf = cr3_conf(&[]);
        let vide = Connection::open_in_memory().expect("base vide");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&vide, "cr3-vide", false, &conf, CR3_T0), AveuDuTenant::default(),
            "zéro page : rien d'établi, rien dit");
        // Une base CHIFFRÉE lue SANS clé : illisible, rien d'établi.
        let _tmp = crate::tmp_possede::TmpPossede::neuf("cr3-illisible");
        let chemin = String::from(&*_tmp.sous("chiffree.db"));
        drop(crate::db_open::PreparedDb::open_keyed(&chemin, Some(CR3_CLE)).expect("base chiffrée préparée"));
        let sans_cle = open_db_keyed(&chemin, None).expect("ouverture paresseuse sans clé");
        assert_eq!(signaler_la_base_de_tenant_en_clair_selon(&sans_cle, "cr3-illisible", false, &conf, CR3_T0),
            AveuDuTenant::default(), "illisible sans clé : rien d'établi, rien dit");
        assert_eq!(lectures_d_en_tete_du_tenant("cr3-illisible"), 1, "contrôle : la lecture a bien été tentée");
    }

    // ── ⑥ CE QUE PORTENT L'ÉVÉNEMENT ET LA LIGNE : LE TENANT ASSAINI, NI CHEMIN NI CLÉ ────────────

    #[test]
    fn cr3_l_aveu_nomme_le_tenant_assaini_sans_chemin_et_n_est_pas_purgeable() {
        // `cfg()` lit l'environnement AVANT la configuration injectée, et un témoin voisin y pose le levier sous le
        // verrou en écriture : lecteur, sinon rouge sous `cargo test` (threads).
        let _env = VERROU_ENV_PROCESSUS.read();
        let _tmp = crate::tmp_possede::TmpPossede::neuf("cr3-nom");
        let (chemin, conn) = cr3_base_claire(&_tmp, "cr3-nom.db");
        assert!(signaler_la_base_de_tenant_en_clair_selon(&conn, "cr3-nom", false, &cr3_conf(&[]), CR3_T0).evenement);
        let (sev, org, msg, champs, dedup): (i64, String, String, String, String) = conn
            .query_row(
                "SELECT severity, origin, message, fields, dedup FROM event WHERE message LIKE ?1",
                params![CR3_MOTIF],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!((sev, org.as_str()), (4, "daemon"));
        assert!(msg.contains("tenant `cr3-nom`"), "le tenant est nommé : {msg}");
        let v: serde_json::Value = serde_json::from_str(&champs).unwrap();
        assert_eq!(v["tenant"], "cr3-nom");
        assert_eq!(v["ack_setting"], CLE_DB_EN_CLAIR_ASSUME);
        assert!(dedup.contains("cr3-nom") && dedup.ends_with(&(CR3_T0 / 3600).to_string()), "dédupliqué par tenant et par heure : {dedup}");
        for attendu in ["`sqlite3` nu", "NE PROTÈGE PAS", CLE_DB_EN_CLAIR_ASSUME, "pas une base de tenant"] {
            assert!(msg.contains(attendu), "l'aveu doit dire « {attendu} » : {msg}");
        }
        for texte in [&msg, &champs] {
            assert!(!texte.contains('/') && !texte.contains(".db"), "aucun chemin : {texte}");
            assert!(!texte.contains(&chemin));
        }
        let purgeables: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM event WHERE message LIKE ?1 AND {RETENTION_NONPURGE}"), params![CR3_MOTIF], |r| r.get(0))
            .unwrap();
        assert_eq!(purgeables, 0, "le prédicat de rétention du produit ne peut effacer aucun aveu de tenant");

        // Un identifiant hors de la forme d'un identifiant de tenant n'entre pas tel quel.
        let (_, autre) = cr3_base_claire(&_tmp, "cr3-nom-hostile.db");
        assert!(signaler_la_base_de_tenant_en_clair_selon(&autre, "../cr3/hostile x", false, &cr3_conf(&[]), CR3_T0).evenement);
        let (msg, champs): (String, String) = autre
            .query_row("SELECT message, fields FROM event WHERE message LIKE ?1", params![CR3_MOTIF], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert!(msg.contains("tenant `!invalid`"), "identifiant hors forme -> `!invalid` : {msg}");
        for texte in [&msg, &champs] {
            assert!(!texte.contains("hostile") && !texte.contains('/'), "l'identifiant brut ne passe pas : {texte}");
        }
    }

    // ── ⑦ LA BASE `default` (CELLE DU PROCESSUS) N'EST PAS DITE UNE SECONDE FOIS ─────────────────

    #[test]
    fn cr3_la_base_du_processus_ouverte_comme_tenant_default_n_est_pas_dite_une_seconde_fois() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if base_en_clair_declaree(&load_config()) {
            crate::tests::canal_de_refus::refuser_de_conclure(module_path!(), "cr3_la_base_du_processus_ouverte_comme_tenant_default_n_est_pas_dite_une_seconde_fois", CR3_AMBIANCE_DECLAREE);
            return;
        }
        let (st, _dir) = mk_mode1_state();
        let principale = st.tenants.default_db_path.as_ref().clone();
        assert!(matches!(st.tenants.chemin_ouvert_lu("default"), Ok(OuvertureDuTenant::Servie(p)) if p == principale),
            "fixture : le tenant `default` est servi sur la base du processus, sans clé");
        assert_eq!(cr3_aveux(&principale, None, "default"), 0,
            "la base du processus est dite par la porte ; l'ouverture comme tenant `default` n'en ajoute pas");
        assert_eq!(lectures_d_en_tete_du_tenant("default"), 0);
    }

    // ── ⑧ LE LEVIER POSÉ DANS LE SEUL FICHIER `PLUME_CONFIG` (MODE NATIF) TAIT L'AVEU D'UN TENANT ────

    /// En hôte natif, la déclaration vit dans le fichier `PLUME_CONFIG`, pas dans l'environnement : l'ouverture
    /// réelle d'un tenant doit la lire là. Contre-épreuves : le même genre de fichier SANS le levier fait parler
    /// l'ouverture (le fichier lu n'est pas un leurre), et l'environnement à `0` passe devant le fichier.
    #[test]
    fn cr3_le_levier_pose_dans_le_seul_fichier_plume_config_tait_l_aveu_a_l_ouverture_d_un_tenant() {
        let _env = VERROU_ENV_PROCESSUS.write(); // POSE `PLUME_CONFIG` et retire le levier de l'environnement
        let (st, dir) = mk_mode1_state();
        let _sans_levier_env = ReglageBackupPose::retire(CLE_DB_EN_CLAIR_ASSUME);
        let avec_levier = String::from(&*dir.sous("plume-avec-levier.conf"));
        std::fs::write(&avec_levier, format!("# mode natif\n{CLE_DB_EN_CLAIR_ASSUME}=1\n")).unwrap();
        let sans_levier = String::from(&*dir.sous("plume-sans-levier.conf"));
        std::fs::write(&sans_levier, "# mode natif, rien de déclaré\n").unwrap();

        let aveux_a_l_ouverture_sous = |tenant: &str, conf: &str| -> i64 {
            let chemin = cr3_tenant(&st, &dir, tenant, "");
            let _conf = ReglageBackupPose::neuf("PLUME_CONFIG", conf);
            assert!(matches!(st.tenants.chemin_ouvert_lu(tenant), Ok(OuvertureDuTenant::Servie(_))), "{tenant} : ouverte, comme avant");
            cr3_aveux(&chemin, None, tenant)
        };
        assert_eq!(aveux_a_l_ouverture_sous("cr3-natif-declare", &avec_levier), 0,
            "levier à 1 dans le seul fichier PLUME_CONFIG : l'ouverture du tenant doit se taire (mode natif)");
        assert_eq!(aveux_a_l_ouverture_sous("cr3-natif-non-declare", &sans_levier), 1,
            "contre-épreuve : un fichier sans le levier, et l'ouverture doit parler");
        let _env_zero = ReglageBackupPose::neuf(CLE_DB_EN_CLAIR_ASSUME, "0");
        assert_eq!(aveux_a_l_ouverture_sous("cr3-natif-env-zero", &avec_levier), 1,
            "l'environnement à 0 passe devant le fichier (env > fichier) : l'ouverture doit parler");
    }

    // ── ⑨ L'INSTANT DE L'AVEU DE LA BASE DU PROCESSUS, POSÉ PAR LA PORTE RÉELLE ───────────────────

    /// Le reste « l'instant de l'aveu n'est pas témoigné » vaut aussi pour la base principale : la porte
    /// (`PreparedDb::open`) date l'aveu de l'ouverture et le range dans la tranche de son heure. Hermétique :
    /// aucune clé d'aucune sorte, aucune déclaration, quel que soit l'environnement de celui qui lance la suite.
    #[test]
    fn cr3_l_aveu_de_la_base_du_processus_est_date_de_son_ouverture_par_la_porte() {
        let _env = VERROU_ENV_PROCESSUS.write(); // retire les clés et pose `PLUME_CONFIG` -> exclut les lecteurs
        let _tmp = crate::tmp_possede::TmpPossede::neuf("cr3-instant-principale");
        let dir = _tmp.racine().chemin().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let _sans_fichier_de_cle = ReglageBackupPose::retire(CLE_DB_KEY_FILE);
        let _sans_cle = ReglageBackupPose::retire(CLE_DB_KEY);
        let _sans_declaration_env = ReglageBackupPose::retire(CLE_DB_EN_CLAIR_ASSUME);
        let _auto = ReglageBackupPose::neuf(CLE_DB_KEY_AUTO_PATH, &p("aucune-cle-auto.key"));
        let conf_vide = p("vide.conf");
        std::fs::write(&conf_vide, "# rien de déclaré\n").unwrap();
        let _conf = ReglageBackupPose::neuf("PLUME_CONFIG", &conf_vide);
        assert!(db_key().is_none(), "contrôle : aucune clé at-rest résolue");

        let base = p("plume.db");
        drop(crate::db_open::PreparedDb::open_keyed(&base, None).expect("base en clair préparée hors de la porte"));
        let avant = now();
        let db = crate::db_open::PreparedDb::open(&base).expect("une base en clair n'est JAMAIS refusée");
        let apres = now();
        let (ts, dedup): (i64, String) = db
            .query_row(
                "SELECT ts, dedup FROM event WHERE message LIKE ?1 AND source='plume-config' AND json_extract(fields,'$.tenant') IS NULL",
                params![CR3_MOTIF],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("la porte a dit la base en clair");
        assert!(avant <= ts && ts <= apres, "l'aveu de la base du processus est daté de l'ouverture : {avant} <= {ts} <= {apres}");
        assert!(dedup.ends_with(&format!("\u{1}plume-base-en-clair-sans-cle-{}", ts / 3600)), "la déduplication suit l'heure de l'ouverture : {dedup:?}");
    }

    // ── ⑩ LA LIGNE DE JOURNAL, LUE SUR LA SORTIE D'ERREUR D'UN SOUS-PROCESSUS ──────────────────────

    const CR3_ENFANT_JOURNAL: &str = "CR3_ENFANT_JOURNAL_DOSSIER";

    /// La ligne `[sqlcipher]` est jugée là où l'exploitant la lit : le journal du processus. Un ENFANT (ce
    /// binaire de test, relancé, environnement hermétique : aucune clé, aucune déclaration) ouvre DEUX fois une
    /// base en clair par la porte, ouvre un tenant en clair par le chemin réel, et appelle DEUX fois l'adaptateur
    /// d'un autre tenant ; le parent compte sur sa sortie d'erreur une ligne, exactement, par base dite.
    #[test]
    fn cr3_la_ligne_de_journal_part_sur_la_sortie_d_erreur_une_fois_par_tenant_et_pour_la_base_du_processus() {
        if let Ok(dossier) = std::env::var(CR3_ENFANT_JOURNAL) {
            let p = |n: &str| format!("{dossier}/{n}");
            let principale = p("principale.db");
            drop(crate::db_open::PreparedDb::open_keyed(&principale, None).expect("enfant : base en clair préparée"));
            drop(crate::db_open::PreparedDb::open(&principale).expect("enfant : première ouverture par la porte"));
            drop(crate::db_open::PreparedDb::open(&principale).expect("enfant : seconde ouverture par la porte"));
            let (st, dir) = mk_mode1_state();
            let _ = cr3_tenant(&st, &dir, "cr3-journal-a", "");
            assert!(matches!(st.tenants.chemin_ouvert_lu("cr3-journal-a"), Ok(OuvertureDuTenant::Servie(_))), "enfant : tenant ouvert");
            let b = p("tenant-b.db");
            for _ in 0..2 {
                let c = crate::db_open::PreparedDb::open_keyed(&b, None).expect("enfant : base du tenant b");
                signaler_la_base_de_tenant_en_clair_si_besoin(&c, "cr3-journal-b", None);
            }
            return;
        }
        let _tmp = crate::tmp_possede::TmpPossede::neuf("cr3-journal");
        let dir = _tmp.racine().chemin().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap();
        let dossier = dir.to_string_lossy().into_owned();
        let conf_vide = format!("{dossier}/vide.conf");
        std::fs::write(&conf_vide, "# rien de déclaré\n").unwrap();
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::base_de_tenant_nee_en_clair_est_dite::cr3_la_ligne_de_journal_part_sur_la_sortie_d_erreur_une_fois_par_tenant_et_pour_la_base_du_processus",
            ])
            .env(CR3_ENFANT_JOURNAL, &dossier)
            .env("PLUME_CONFIG", &conf_vide)
            .env(CLE_DB_KEY_AUTO_PATH, format!("{dossier}/aucune-cle-auto.key"))
            .env_remove(CLE_DB_KEY)
            .env_remove(CLE_DB_KEY_FILE)
            .env_remove(CLE_DB_EN_CLAIR_ASSUME)
            .output()
            .expect("enfant lancé");
        let err = String::from_utf8_lossy(&sortie.stderr);
        assert!(sortie.status.success(), "l'enfant a ouvert ses bases : {err}");
        let lignes = |texte: String| err.matches(&format!("[sqlcipher] {texte}")).count();
        assert_eq!(lignes(aveu_base_de_tenant_en_clair("cr3-journal-a")), 1,
            "ouverture réelle d'un tenant en clair : sa ligne de journal part, une fois\n{err}");
        assert_eq!(lignes(aveu_base_de_tenant_en_clair("cr3-journal-b")), 1,
            "deux constats pour le même tenant dans un processus : une seule ligne\n{err}");
        assert_eq!(lignes(aveu_base_en_clair()), 1,
            "deux ouvertures par la porte de la base en clair du processus : une seule ligne\n{err}");
    }

    // ── ⑪ LA LIGNE DE JOURNAL PORTE L'IDENTIFIANT ASSAINI, JAMAIS L'IDENTIFIANT BRUT ────────────────

    const CR3_ENFANT_JOURNAL_HOSTILE: &str = "CR3_ENFANT_JOURNAL_HOSTILE_DOSSIER";
    /// Marque portée par CHAQUE identifiant hostile : elle ne peut paraître sur la sortie d'erreur que si un
    /// identifiant brut y est passé.
    const CR3_MARQUE_BRUTE: &str = "CR3BRUT";

    /// Identifiants hors de la forme d'un identifiant de tenant, tels qu'une ligne du catalogue écrite hors des
    /// chemins de provisionnement pourrait en porter : retour à la ligne (une fausse ligne `[sqlcipher]`
    /// injectée), retour chariot, caractères de contrôle C0 et C1, séquences d'échappement de terminal (CSI et
    /// OSC), chemin avec espace (le cas de ⑥), et longueur démesurée faite des seuls caractères admis.
    fn cr3_identifiants_hostiles() -> Vec<String> {
        vec![
            format!("cr3-{CR3_MARQUE_BRUTE}-nl\n[sqlcipher] fausse ligne injectee"),
            format!("cr3-{CR3_MARQUE_BRUTE}-cr\rremplace-la-ligne"),
            format!("cr3-{CR3_MARQUE_BRUTE}-ctl\u{0}\u{7}\u{8}\u{7f}\u{9b}fin"),
            format!("\u{1b}[31mcr3-{CR3_MARQUE_BRUTE}-csi\u{1b}[0m\u{1b}[2J"),
            format!("\u{1b}]0;cr3-{CR3_MARQUE_BRUTE}-osc\u{7}"),
            format!("../cr3/{CR3_MARQUE_BRUTE} hostile x"),
            format!("cr3-{CR3_MARQUE_BRUTE}-{}", "x".repeat(300)),
        ]
    }

    /// Le cœur injectable reçoit des identifiants hostiles ; la sortie d'erreur RÉELLE d'un ENFANT hermétique
    /// (aucune clé, aucune déclaration) est lue par le parent. Chaque identifiant a sa base et y est constaté
    /// DEUX fois. Attendu : une ligne `[sqlcipher]` par base, exactement la forme assainie (`!invalid`), aucun
    /// caractère de contrôle, aucun fragment brut.
    #[test]
    fn cr3_la_ligne_de_journal_d_un_tenant_porte_l_identifiant_assaini_jamais_le_brut() {
        if let Ok(dossier) = std::env::var(CR3_ENFANT_JOURNAL_HOSTILE) {
            let conf = cr3_conf(&[]);
            for (i, hostile) in cr3_identifiants_hostiles().iter().enumerate() {
                let c = crate::db_open::PreparedDb::open_keyed(&format!("{dossier}/hostile-{i}.db"), None)
                    .expect("enfant : base en clair préparée");
                let premier = signaler_la_base_de_tenant_en_clair_selon(&c, hostile, false, &conf, CR3_T0);
                assert!(premier.journal && premier.evenement, "enfant : cas {i}, premier constat dit");
                let second = signaler_la_base_de_tenant_en_clair_selon(&c, hostile, false, &conf, CR3_T0 + 60);
                assert!(!second.journal, "enfant : cas {i}, pas de seconde ligne pour cette base");
            }
            return;
        }
        let hostiles = cr3_identifiants_hostiles();
        assert!(hostiles.len() >= 7, "plancher : les sept familles d'identifiants hostiles sont jouées");
        for h in &hostiles {
            assert!(!crate::state::tenant_slug_ok(h), "fixture : {h:?} est hors de la forme d'un identifiant");
            assert!(h.contains(CR3_MARQUE_BRUTE), "fixture : {h:?} porte la marque");
        }
        let _tmp = crate::tmp_possede::TmpPossede::neuf("cr3-journal-hostile");
        let dir = _tmp.racine().chemin().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap();
        let dossier = dir.to_string_lossy().into_owned();
        let conf_vide = format!("{dossier}/vide.conf");
        std::fs::write(&conf_vide, "# rien de déclaré\n").unwrap();
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::base_de_tenant_nee_en_clair_est_dite::cr3_la_ligne_de_journal_d_un_tenant_porte_l_identifiant_assaini_jamais_le_brut",
            ])
            .env(CR3_ENFANT_JOURNAL_HOSTILE, &dossier)
            .env("PLUME_CONFIG", &conf_vide)
            .env(CLE_DB_KEY_AUTO_PATH, format!("{dossier}/aucune-cle-auto.key"))
            .env_remove(CLE_DB_KEY)
            .env_remove(CLE_DB_KEY_FILE)
            .env_remove(CLE_DB_EN_CLAIR_ASSUME)
            .output()
            .expect("enfant lancé");
        let err = String::from_utf8_lossy(&sortie.stderr);
        assert!(sortie.status.success(), "l'enfant a constaté ses bases : {:?}", err);

        let attendue = format!("[sqlcipher] {}", aveu_base_de_tenant_en_clair("!invalid"));
        let lignes_sqlcipher: Vec<&str> = err.lines().filter(|l| l.contains("[sqlcipher]")).collect();
        assert_eq!(lignes_sqlcipher.len(), hostiles.len(),
            "une ligne `[sqlcipher]`, et une seule, par base de tenant hostile : {lignes_sqlcipher:?}");
        assert!(lignes_sqlcipher.iter().all(|l| *l == attendue),
            "chaque ligne nomme le tenant `!invalid`, à l'octet de la forme assainie : {lignes_sqlcipher:?}");
        assert!(err.chars().all(|c| c == '\n' || !c.is_control()),
            "aucun caractère de contrôle sur la sortie d'erreur : {:?}", err);
        assert!(!err.contains(CR3_MARQUE_BRUTE) && !err.contains('\u{1b}'),
            "aucun fragment brut d'un identifiant hostile : {:?}", err);
        for h in &hostiles {
            assert!(!err.contains(h.as_str()), "l'identifiant brut {h:?} ne passe pas au journal");
        }
    }
}
