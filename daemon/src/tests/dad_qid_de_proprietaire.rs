// ================================================================================================
// P10.32-c — LE QID D'ANNULATION PORTE SON PROPRIÉTAIRE PAR LE TYPE (`QidDeProprietaire`)
// ================================================================================================
// Le lien entre un qid et son propriétaire était un TEXTE : une marque en tête du qid, relue par le
// registre d'annulation. Un qid sans marque posait une entrée sans propriétaire, annulable par tout
// appelant de la base, et seul un témoin qui cherchait dans le source les appelants passant un qid brut
// l'empêchait. Le registre (`cancel_register`), `run_query_ex`, `run_on_conn` et les chemins du tier froid
// prennent désormais un `QidDeProprietaire` (module `qid_de_proprietaire`, champs privés, aucune conversion
// depuis un texte, un seul constructeur hors tests qui lit le propriétaire dans l'`AuthUser`).
//
// Qu'un texte du client ne compile pas à leur place (alias d'import, `r#run_query_ex`, macro locale) est
// prouvé par une SONDE DE COMPILATION, pas par un test : un test ne peut pas contenir du code qui ne
// compile pas.
//
// TÉMOINS, chacun avec la mutation du produit qui le fait rougir (retirée du source livré) :
//   · `dad_proprio_du_corps` — le constructeur prend le propriétaire dans le corps ;
//   · `dad_imite` — le constructeur relit l'ancienne forme liée en tête du qid ;
//   · `dad_tous` — toute entrée est annulable par tout appelant de la base ;
//   · `dad_un_seul` — l'annulation s'arrête à la première entrée du qid ;
//   · `dad_bases` — l'annulation cherche le qid dans toutes les bases ;
//   · `dad_sans_qid` — une requête sans qid pose quand même une entrée ;
//   · `dad_store_qid_ignore` — le contrat `EventStore` ignore le qid texte au lieu de le refuser ;
//   · `dad_deduit` — la classe de consommateur ne voit plus le qid ;
//   · `run_query_ex` ou la page de l'union froide (`cold_union_query`) ne transmet plus le qid à
//     `run_on_conn` : la lecture n'est plus annulable (`dad_e2_*`) ;
//   · le site d'observation de `run_on_conn` passe `None` à la classe de consommateur (`dad_e6_le_site_*`).

#[cfg(test)]
mod dad_qid_de_proprietaire {
    use super::annulation_reiteree::{compte, Instruments, LONGUE, SUIVANTE};
    use crate::qid_de_proprietaire::QidDeProprietaire;
    use crate::query_exec::DemandeurDAnnulation;
    use rusqlite::Connection;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// La route `/api/cancel` (gestionnaire `handlers::query::cancel`) jouée dans un exécuteur à part, sur CE
    /// fil. Rend le statut et le corps servis, entiers.
    fn route_cancel(st: &super::AppState, au: &super::AuthUser, qid: &str) -> (u16, serde_json::Value) {
        let exec = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("exécuteur de test");
        exec.block_on(async {
            let r = crate::handlers::query::cancel(
                axum::extract::State(st.clone()),
                axum::Extension(au.clone()),
                axum::Json(serde_json::json!({ "qid": qid })),
            )
            .await;
            let statut = r.status().as_u16();
            let corps = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("corps lisible");
            (statut, serde_json::from_slice(&corps).expect("corps JSON"))
        })
    }

    /// Le qid que `/api/query` bâtit pour `au` à partir de ce corps.
    fn qid_de_la_route(au: &super::AuthUser, corps: serde_json::Value) -> Option<QidDeProprietaire> {
        QidDeProprietaire::de_la_requete(au, &corps)
    }

    /// Les entrées du registre d'annulation posées sur cette base, toutes clés confondues.
    fn entrees_de_la_base(base: &str) -> usize {
        crate::query_exec::QUERY_CANCEL
            .get()
            .map(|r| r.lock().iter().filter(|((b, _), _)| b == base).map(|(_, v)| v.len()).sum())
            .unwrap_or(0)
    }

    /// E1 — LE PROPRIÉTAIRE VIENT DE L'APPELANT AUTHENTIFIÉ, JAMAIS DU CORPS. Un corps qui nomme un autre
    /// compte sous tous les noms plausibles ne change rien ; le qid est rogné ; sans qid textuel non vide,
    /// rien n'est annulable.
    #[test]
    fn dad_e1_le_proprietaire_vient_de_l_appelant_jamais_du_corps() {
        let alice = super::sp_au("alice", "viewer");
        let corps = serde_json::json!({
            "qid": "  q-1  ", "name": "bob", "user": "bob", "owner": "bob", "proprietaire": "bob", "au": { "name": "bob" }
        });
        let q = qid_de_la_route(&alice, corps).expect("un qid non vide doit être retenu");
        assert_eq!(q.proprietaire(), "alice", "le propriétaire doit être l'appelant authentifié, jamais un nom lu dans le corps");
        assert_eq!(q.qid(), "q-1", "le qid du client est rogné, comme avant");
        for sans in [serde_json::json!({}), serde_json::json!({ "qid": "   " }), serde_json::json!({ "qid": 7 }), serde_json::json!({ "qid": null })] {
            assert!(qid_de_la_route(&alice, sans.clone()).is_none(), "aucun qid annulable ne doit naître de {sans}");
        }
    }

    /// E3 — UN QID QUI IMITE L'ANCIENNE FORME LIÉE (`\u{1}3:bob…`) EST UN SIMPLE TEXTE, au nom de celui qui
    /// l'envoie : Bob ne l'annule par aucune de ses lectures possibles, son auteur oui. Et la marque, la
    /// variante sans propriétaire et le déliement ont quitté le source.
    #[test]
    fn dad_e3_un_qid_qui_imite_l_ancienne_forme_est_un_texte_au_nom_de_son_auteur() {
        let (st, _p) = super::sp_state("dad-imite");
        let (alice, bob) = (super::sp_au("alice", "viewer"), super::sp_au("bob", "viewer"));
        let base = crate::req_db_path(&st, &alice);
        let imite = "\u{1}3:bobx";
        let q = qid_de_la_route(&alice, serde_json::json!({ "qid": imite })).expect("qid retenu");
        assert_eq!((q.proprietaire(), q.qid()), ("alice", imite), "le qid imité doit rester un texte opaque, au nom d'Alice");
        let c = Connection::open_in_memory().unwrap();
        let drapeau = Arc::new(AtomicBool::new(false));
        let entree = crate::query_exec::cancel_register(&base, &q, c.get_interrupt_handle(), drapeau.clone());
        for lu in [imite, "x", "bobx", "\u{1}3:bob"] {
            assert_eq!(
                route_cancel(&st, &bob, lu),
                (200, serde_json::json!({ "cancelled": 0, "qid": lu })),
                "Bob a atteint la requête d'Alice par le qid {lu:?}"
            );
        }
        assert!(!drapeau.load(Ordering::SeqCst), "la requête d'Alice a été annulée par Bob");
        assert_eq!(route_cancel(&st, &alice, imite).1["cancelled"], 1, "Alice, son auteur, annule le qid qu'elle a envoyé");
        assert!(drapeau.load(Ordering::SeqCst));
        drop(entree);

        let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for f in ["query_exec.rs", "qid_de_proprietaire.rs"] {
            let src = std::fs::read_to_string(racine.join(f)).expect("source lisible");
            for disparu in ["NonLie", "MARQUE_DU_QID_LIE", "delier_le_qid", "\\u{1}", "ProprietaireDeLaRequete"] {
                assert!(!src.contains(disparu), "{f} porte encore `{disparu}` : le lien qid/propriétaire redevient un texte");
            }
        }
    }

    /// E4 — PROPRIÉTAIRE, ADMIN, AUTRE COMPTE, joués par la route pendant que la requête d'Alice est en vol.
    /// Bob (éditeur, même base) reçoit EXACTEMENT la réponse d'un qid inconnu (statut et corps) et la requête
    /// d'Alice finit entière ; Alice et un admin l'annulent.
    #[test]
    fn dad_e4_le_proprietaire_et_un_admin_annulent_un_autre_compte_recoit_la_reponse_d_un_qid_inconnu() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // run_on_conn lit PLUME_QUERY_MAX
        let (st, _p) = super::sp_state("dad-proprietaire");
        let (alice, bob, adm) = (super::sp_au("alice", "viewer"), super::sp_au("bob", "editor"), super::sp_au("adm", "admin"));
        let base = crate::req_db_path(&st, &alice);
        assert_eq!(base, crate::req_db_path(&st, &bob), "instrument : les comptes doivent partager la base");
        let qid = "dad-qid-d-alice";
        let q = qid_de_la_route(&alice, serde_json::json!({ "qid": qid })).expect("qid retenu");
        let c = Connection::open_in_memory().unwrap();
        let _i = Instruments::poser(&Arc::new(AtomicUsize::new(0)));
        let reference = route_cancel(&st, &bob, qid);
        assert_eq!(reference, (200, serde_json::json!({ "cancelled": 0, "qid": qid })), "instrument : réponse d'un qid inconnu");

        let vue_par_bob = Arc::new(parking_lot::Mutex::new(None));
        {
            let (st, bob, vue) = (st.clone(), bob.clone(), vue_par_bob.clone());
            crate::query_exec::avant_la_preparation_de_ce_fil(Some(Box::new(move || {
                *vue.lock() = Some(route_cancel(&st, &bob, qid));
            })));
        }
        let r = crate::query_exec::run_on_conn(&c, &base, SUIVANTE, 600_000, Some(&q));
        crate::query_exec::avant_la_preparation_de_ce_fil(None);
        assert_eq!(vue_par_bob.lock().clone(), Some(reference), "Bob doit recevoir EXACTEMENT la réponse d'un qid inconnu");
        let v = r.unwrap_or_else(|e| panic!("la requête d'Alice a été annulée par Bob : {e}"));
        assert_eq!(compte(&v), 2_000_000, "la requête d'Alice doit finir entière malgré l'annulation de Bob");

        for (qui, au) in [("Alice", &alice), ("l'admin", &adm)] {
            let vue = Arc::new(parking_lot::Mutex::new(None));
            {
                let (st, au, vue) = (st.clone(), au.clone(), vue.clone());
                crate::query_exec::avant_la_preparation_de_ce_fil(Some(Box::new(move || {
                    *vue.lock() = Some(route_cancel(&st, &au, qid));
                })));
            }
            let r = crate::query_exec::run_on_conn(&c, &base, LONGUE, 600_000, Some(&q));
            crate::query_exec::avant_la_preparation_de_ce_fil(None);
            assert_eq!(vue.lock().clone(), Some((200, serde_json::json!({ "cancelled": 1, "qid": qid }))), "annulation par {qui}");
            assert_eq!(r.expect_err("la requête annulée doit être abandonnée"), "requête annulée par l'utilisateur", "annulée par {qui}");
        }
    }

    /// E4 — LA PAGE ET LE COUNT D'UN MÊME QID sont annulés ensemble par leur propriétaire.
    #[test]
    fn dad_e4_la_page_et_le_count_d_un_meme_qid_sont_annules_ensemble() {
        let (st, _p) = super::sp_state("dad-page-et-count");
        let alice = super::sp_au("alice", "viewer");
        let base = crate::req_db_path(&st, &alice);
        let corps = serde_json::json!({ "qid": "dad-page-et-count" });
        let (q_page, q_count) = (qid_de_la_route(&alice, corps.clone()).unwrap(), qid_de_la_route(&alice, corps).unwrap());
        let (c_page, c_count) = (Connection::open_in_memory().unwrap(), Connection::open_in_memory().unwrap());
        let (d_page, d_count) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let e_page = crate::query_exec::cancel_register(&base, &q_page, c_page.get_interrupt_handle(), d_page.clone());
        let e_count = crate::query_exec::cancel_register(&base, &q_count, c_count.get_interrupt_handle(), d_count.clone());
        assert_eq!(route_cancel(&st, &alice, "dad-page-et-count").1["cancelled"], 2, "la page ET le COUNT doivent être atteints");
        assert!(d_page.load(Ordering::SeqCst) && d_count.load(Ordering::SeqCst), "les deux drapeaux doivent être posés");
        drop((e_page, e_count));
    }

    /// E4 — DEUX BASES NE SE CROISENT PAS : le même qid, au nom du même compte, en vol sur deux bases ;
    /// l'annulation venue de B n'atteint que B.
    #[test]
    fn dad_e4_deux_bases_ne_se_croisent_pas() {
        let (st_a, _pa) = super::sp_state("dad-base-a");
        let (st_b, _pb) = super::sp_state("dad-base-b");
        let alice = super::sp_au("alice", "viewer");
        let (base_a, base_b) = (crate::req_db_path(&st_a, &alice), crate::req_db_path(&st_b, &alice));
        assert_ne!(base_a, base_b, "instrument : deux bases distinctes");
        let corps = serde_json::json!({ "qid": "dad-qid-partage" });
        let (q_a, q_b) = (qid_de_la_route(&alice, corps.clone()).unwrap(), qid_de_la_route(&alice, corps).unwrap());
        let (c_a, c_b) = (Connection::open_in_memory().unwrap(), Connection::open_in_memory().unwrap());
        let (d_a, d_b) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let e_a = crate::query_exec::cancel_register(&base_a, &q_a, c_a.get_interrupt_handle(), d_a.clone());
        let e_b = crate::query_exec::cancel_register(&base_b, &q_b, c_b.get_interrupt_handle(), d_b.clone());
        assert_eq!(route_cancel(&st_b, &alice, "dad-qid-partage").1["cancelled"], 1, "B annule sa seule requête");
        assert!(d_b.load(Ordering::SeqCst), "la requête de B doit être annulée");
        assert!(!d_a.load(Ordering::SeqCst), "l'annulation venue de B a atteint la requête de A");
        drop((e_a, e_b));
    }

    /// E4 — SANS QID, LA REQUÊTE N'EST PAS ANNULABLE : pendant son exécution, aucune entrée n'est posée au
    /// registre pour sa base ; avec un qid, une entrée l'est (contrôle de l'instrument).
    #[test]
    fn dad_e4_sans_qid_la_requete_n_est_pas_annulable() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // run_on_conn lit PLUME_QUERY_MAX
        let base = ":memory:dad-sans-qid";
        let c = Connection::open_in_memory().unwrap();
        let _i = Instruments::poser(&Arc::new(AtomicUsize::new(0)));
        let vues = Arc::new(parking_lot::Mutex::new(Vec::new()));
        for qid in [None, Some(QidDeProprietaire::pour_les_tests("alice", "dad-avec-qid"))] {
            {
                let vues = vues.clone();
                crate::query_exec::avant_la_preparation_de_ce_fil(Some(Box::new(move || vues.lock().push(entrees_de_la_base(base)))));
            }
            let r = crate::query_exec::run_on_conn(&c, base, "SELECT 1", 600_000, qid.as_ref());
            crate::query_exec::avant_la_preparation_de_ce_fil(None);
            r.expect("la requête doit aboutir");
        }
        assert_eq!(*vues.lock(), vec![0, 1], "sans qid : aucune entrée en vol ; avec qid : une (instrument)");
        assert_eq!(entrees_de_la_base(base), 0, "le registre doit être vide après les requêtes");
    }

    /// E5 — LE CONTRAT `EventStore` DE LA CAISSE PARTAGÉE (qid TEXTE) NE POSE JAMAIS D'ENTRÉE SANS
    /// PROPRIÉTAIRE : un qid texte y est refusé par l'erreur nommée, avant toute compilation ni exécution
    /// (un GXQL invalide et une base absente ne changent pas l'erreur ; le cœur d'exécution n'est jamais
    /// atteint) ; `None` lit comme avant.
    #[test]
    fn dad_e5_le_contrat_event_store_refuse_un_qid_texte_avant_toute_lecture() {
        use guatx_core::store::{EventStore, StoreError};
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // run_on_conn lit PLUME_QUERY_MAX
        let (st, _p) = super::sp_state("dad-contrat-store");
        let base = crate::req_db_path(&st, &super::sp_au("alice", "viewer"));
        let s = crate::store();
        let masques = guatx_core::soql::FieldMaskSet::new();
        let atteint = Arc::new(AtomicBool::new(false));
        {
            let atteint = atteint.clone();
            crate::query_exec::avant_la_preparation_de_ce_fil(Some(Box::new(move || atteint.store(true, Ordering::SeqCst))));
        }
        let refus = StoreError::Backend(crate::REFUS_D_UN_QID_SANS_PROPRIETAIRE.to_string()).to_string();
        for (b, soql) in [(base.as_str(), "search source=sshd | stats count"), ("/chemin/absent/dad.db", "search ((( | pas du gxql")] {
            for q in ["dad-q", "\u{1}3:bobx"] {
                let r = EventStore::query_soql(&s, b, soql, 0, 0, None, 5_000, Some(q)).map_err(|e| e.to_string());
                assert_eq!(r.err(), Some(refus.clone()), "query_soql doit refuser le qid texte {q:?} par l'erreur nommée");
                let r = EventStore::query_soql_masked(&s, b, soql, 0, 0, None, 5_000, Some(q), &masques).map_err(|e| e.to_string());
                assert_eq!(r.err(), Some(refus.clone()), "query_soql_masked doit refuser le qid texte {q:?} par l'erreur nommée");
            }
        }
        assert!(!atteint.load(Ordering::SeqCst), "le cœur d'exécution a été atteint avec un qid sans propriétaire");
        assert_eq!(entrees_de_la_base(&base), 0, "aucune entrée ne doit rester au registre");
        let v = EventStore::query_soql(&s, &base, "search source=sshd | stats count", 0, 0, None, 5_000, None).expect("None lit comme avant");
        assert_eq!(v["rows"][0][0].as_i64(), Some(0), "None : la lecture aboutit (base sans événement sshd)");
        let v = EventStore::query_soql_masked(&s, &base, "search source=sshd | stats count", 0, 0, None, 5_000, None, &masques)
            .expect("None lit comme avant (masqué)");
        assert_eq!(v["rows"][0][0].as_i64(), Some(0));
        assert!(atteint.load(Ordering::SeqCst), "instrument : la lecture sans qid n'est pas passée par le cœur d'exécution");
        crate::query_exec::avant_la_preparation_de_ce_fil(None);
    }

    /// E6 — LA CLASSE DE CONSOMMATEUR EST INCHANGÉE : une lecture porteuse d'un qid reste celle de
    /// l'analyste, quel que soit son budget ; sans qid, le budget décide comme avant.
    #[test]
    fn dad_e6_une_requete_avec_qid_reste_analyste() {
        use crate::index_usage::Consommateur;
        let interactif = crate::query_budget_interactive_ms();
        let q = QidDeProprietaire::pour_les_tests("alice", "dad-classe");
        assert_eq!(crate::query_exec::consommateur_de_la_lecture(interactif, Some(&q)), Consommateur::Analyste);
        assert_eq!(crate::query_exec::consommateur_de_la_lecture(interactif + 1, Some(&q)), Consommateur::Analyste);
        assert_eq!(crate::query_exec::consommateur_de_la_lecture(interactif, None), Consommateur::Interactif);
        assert_eq!(crate::query_exec::consommateur_de_la_lecture(interactif + 1, None), Consommateur::Automatique);
    }

    /// E6 — AU SITE D'APPEL : la classe que `run_on_conn` remet à l'observatoire d'usage des index est
    /// celle de l'analyste pour une lecture porteuse d'un qid, quel que soit son budget ; sans qid, le budget
    /// décide comme avant. Juge le site, pas seulement l'aide `consommateur_de_la_lecture`.
    #[test]
    fn dad_e6_le_site_de_run_on_conn_classe_une_lecture_avec_qid_en_analyste() {
        use crate::index_usage::Consommateur;
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // run_on_conn lit PLUME_QUERY_MAX
        let interactif = crate::query_budget_interactive_ms();
        let c = Connection::open_in_memory().unwrap();
        let q = QidDeProprietaire::pour_les_tests("alice", "dad-classe-du-site");
        let cas = [
            (interactif, Some(&q), Consommateur::Analyste),
            (interactif + 1, Some(&q), Consommateur::Analyste),
            (interactif, None, Consommateur::Interactif),
            (interactif + 1, None, Consommateur::Automatique),
        ];
        for (budget, qid, attendue) in cas {
            let _ = crate::query_exec::classe_observee_sur_ce_fil();
            crate::query_exec::run_on_conn(&c, ":memory:dad-classe-du-site", "SELECT 1", budget, qid).expect("la lecture doit aboutir");
            assert_eq!(
                crate::query_exec::classe_observee_sur_ce_fil(),
                Some(attendue),
                "classe remise par run_on_conn (budget {budget}, qid présent : {})",
                qid.is_some()
            );
        }
    }

    /// E2 — LE QID DESCEND DE `run_query_ex` (le chemin de `/api/query`) JUSQU'AU REGISTRE : une lecture
    /// lancée par `run_query_ex` avec le qid d'Alice est annulée par la route `/api/cancel` d'Alice.
    #[test]
    fn dad_e2_une_lecture_passee_par_run_query_ex_s_annule_par_son_qid() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // run_on_conn lit PLUME_QUERY_MAX
        let (st, _p) = super::sp_state("dad-run-query-ex");
        let alice = super::sp_au("alice", "viewer");
        let base = crate::req_db_path(&st, &alice);
        let qid = "dad-qid-run-query-ex";
        let q = qid_de_la_route(&alice, serde_json::json!({ "qid": qid })).expect("qid retenu");
        let _i = Instruments::poser(&Arc::new(AtomicUsize::new(0)));
        let vue = Arc::new(parking_lot::Mutex::new(None));
        {
            let (st, alice, vue) = (st.clone(), alice.clone(), vue.clone());
            crate::query_exec::avant_la_preparation_de_ce_fil(Some(Box::new(move || {
                *vue.lock() = Some(route_cancel(&st, &alice, qid));
            })));
        }
        let r = crate::query_exec::run_query_ex(&base, LONGUE, 600_000, Some(&q));
        crate::query_exec::avant_la_preparation_de_ce_fil(None);
        assert_eq!(
            vue.lock().clone(),
            Some((200, serde_json::json!({ "cancelled": 1, "qid": qid }))),
            "la lecture de run_query_ex doit être inscrite sous le qid de son propriétaire"
        );
        assert_eq!(r.expect_err("la lecture annulée doit être abandonnée"), "requête annulée par l'utilisateur");
    }

    /// E2 (tier froid) — LE QID DESCEND DE `cold_union_query` JUSQU'AU REGISTRE : la page d'une lecture de
    /// l'union chaud∪froid, lancée avec le qid d'Alice, est annulée par la route `/api/cancel` d'Alice.
    #[cfg(feature = "cold_tier")]
    #[test]
    fn dad_e2_une_lecture_de_l_union_froide_s_annule_par_son_qid() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // run_on_conn lit PLUME_QUERY_MAX
        let (st, _p) = super::sp_state("dad-union-froide");
        let alice = super::sp_au("alice", "viewer");
        let base = crate::req_db_path(&st, &alice);
        let qid = "dad-qid-union-froide";
        let q = qid_de_la_route(&alice, serde_json::json!({ "qid": qid })).expect("qid retenu");
        let _i = Instruments::poser(&Arc::new(AtomicUsize::new(0)));
        let vue = Arc::new(parking_lot::Mutex::new(None));
        {
            let (st, alice, vue) = (st.clone(), alice.clone(), vue.clone());
            crate::query_exec::avant_la_preparation_de_ce_fil(Some(Box::new(move || {
                *vue.lock() = Some(route_cancel(&st, &alice, qid));
            })));
        }
        let conf = std::collections::HashMap::new();
        let frontiere = 1_700_000_000_i64;
        let r = crate::cold_store::cold_union_query(&base, &conf, None, frontiere, frontiere + 1, frontiere, LONGUE, None, 600_000, Some(&q), &[]);
        crate::query_exec::avant_la_preparation_de_ce_fil(None);
        assert_eq!(
            vue.lock().clone(),
            Some((200, serde_json::json!({ "cancelled": 1, "qid": qid }))),
            "la page de l'union froide doit être inscrite sous le qid de son propriétaire"
        );
        match r {
            Err(e) => assert_eq!(e, "requête annulée par l'utilisateur"),
            Ok(_) => panic!("la lecture annulée de l'union froide a abouti"),
        }
    }

    /// Le demandeur d'annulation reste lu dans l'`AuthUser` (contrôle de l'instrument des témoins E4).
    #[test]
    fn dad_le_registre_n_annule_que_pour_le_proprietaire_ou_un_admin() {
        let base = ":memory:dad-registre";
        let c = Connection::open_in_memory().unwrap();
        let d = Arc::new(AtomicBool::new(false));
        let e = crate::query_exec::cancel_register(base, &QidDeProprietaire::pour_les_tests("alice", "dad-r"), c.get_interrupt_handle(), d.clone());
        let (bob, adm) = (super::sp_au("bob", "editor"), super::sp_au("adm", "admin"));
        assert_eq!(crate::query_exec::annuler_les_requetes_de(base, "dad-r", &DemandeurDAnnulation::de(&bob)), 0, "Bob n'est pas le propriétaire");
        assert!(!d.load(Ordering::SeqCst));
        assert_eq!(crate::query_exec::annuler_les_requetes_de(base, "dad-r", &DemandeurDAnnulation::de(&adm)), 1, "un admin annule");
        drop(e);
    }
}
