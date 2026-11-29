// `P10.34-t` — inclus DANS le module `ck2_restauration_corps_des_declencheurs_et_des_vues`
// (`restauration_corps_des_declencheurs_et_des_vues.rs`) : ces témoins empruntent ses outils (`refusee`,
// `dump_avec_tables`, `clair`, `hors_liste`) par `use super::*`.

    // =================================================================================================
    // LES TEXTES D'UNE VERSION ANTÉRIEURE (`backup/restauration_liste_fermee.rs` : `DECLENCHEURS_ET_VUES_HISTORIQUES`,
    // `couple_admis`, `ListeFermee::juger_les_declencheurs_et_les_vues`).
    //
    // LE DÉFAUT, LU SUR 30292e89 : le corps était jugé contre le seul ensemble de référence du binaire courant. Le jour
    // où une version change le texte d'un déclencheur ou d'une vue, toute archive d'avant, qui porte l'ancien texte, est
    // refusée (`un_texte_d_une_version_anterieure_sans_consignation_est_refuse_dans_les_deux_formats` le mesure), et rien
    // ne signalait ce changement.
    //
    // DÉSORMAIS : un texte historique consigné (couple nom et texte, à l'octet) est admis exactement comme un membre de
    // l'ensemble de référence, dans les deux formats ; tout autre texte garde la cause d'aujourd'hui ; un texte historique
    // passe sous la même liste et le même autoriseur que tout autre. L'ensemble de production est vide : ces témoins
    // posent leurs textes historiques par `crochets_de_restauration::avec_des_textes_historiques`. Les textes que cette
    // révision publie (`DECLENCHEURS_ET_VUES_PUBLIES`) sont tenus égaux à l'ensemble de référence ; la garde
    // `check_a_trigger_or_view_text_never_changes_without_its_old_text_consigned.py` relit cette liste dans l'histoire du
    // dépôt.
    // =================================================================================================
    mod cp2_textes_historiques {
        use super::*;

        /// LES TEXTES DE RÉFÉRENCE QUE CETTE RÉVISION PUBLIE : (nom, texte de `sqlite_master.sql`), à l'octet, égaux à
        /// l'ensemble de référence (`les_textes_publies_sont_l_ensemble_de_reference`). La garde de source relit cette liste
        /// dans chaque révision du dépôt : un texte qu'une révision a publié et que l'arbre ne porte plus, ni ici ni dans
        /// `DECLENCHEURS_ET_VUES_HISTORIQUES`, la fait rougir. Chaque entrée s'écrit `("<nom>", r#"<texte>"#)`, seule forme
        /// qu'elle lit.
        const DECLENCHEURS_ET_VUES_PUBLIES: [(&str, &str); 7] = [
            ("event_ad", r#"CREATE TRIGGER event_ad AFTER DELETE ON event BEGIN
  INSERT INTO event_fts(event_fts,rowid,message,source,category)
  VALUES ('delete',old.id,old.message,old.source,old.category);
END"#),
            ("event_ai", r#"CREATE TRIGGER event_ai AFTER INSERT ON event BEGIN
  INSERT INTO event_fts(rowid,message,source,category)
  VALUES (new.id,new.message,new.source,new.category);
END"#),
            ("event_ff_ad", r#"CREATE TRIGGER event_ff_ad AFTER DELETE ON event WHEN old.fields IS NOT NULL AND json_valid(old.fields) BEGIN INSERT INTO event_fields_fts(event_fields_fts, rowid, v) SELECT 'delete', old.id, group_concat(je.value, ' ') FROM json_each(old.fields) je WHERE je.value IS NOT NULL AND je.type IN ('text','integer','real'); END"#),
            ("event_ff_ai", r#"CREATE TRIGGER event_ff_ai AFTER INSERT ON event WHEN new.fields IS NOT NULL AND json_valid(new.fields) BEGIN INSERT INTO event_fields_fts(rowid, v) SELECT new.id, group_concat(je.value, ' ') FROM json_each(new.fields) je WHERE je.value IS NOT NULL AND je.type IN ('text','integer','real'); END"#),
            ("view_dashboard_suit_l_effacement", r#"CREATE TRIGGER view_dashboard_suit_l_effacement AFTER DELETE ON dashboard BEGIN
        DELETE FROM view_dashboard WHERE dashboard_id = OLD.id;
    END"#),
            ("view_dashboard_suit_l_insertion", r#"CREATE TRIGGER view_dashboard_suit_l_insertion AFTER INSERT ON dashboard
    WHEN NEW.view_id IS NOT NULL BEGIN
        INSERT OR IGNORE INTO view_dashboard(view_id, dashboard_id, explicite) VALUES(NEW.view_id, NEW.id, 0);
    END"#),
            ("view_dashboard_suit_la_vue_principale", r#"CREATE TRIGGER view_dashboard_suit_la_vue_principale AFTER UPDATE OF view_id ON dashboard
    WHEN OLD.view_id IS NOT NEW.view_id BEGIN
        DELETE FROM view_dashboard WHERE view_id = OLD.view_id AND dashboard_id = OLD.id AND explicite = 0;
        INSERT OR IGNORE INTO view_dashboard(view_id, dashboard_id, explicite) SELECT NEW.view_id, NEW.id, 0 WHERE NEW.view_id IS NOT NULL;
    END"#),
        ];

        /// UN TEXTE D'UNE VERSION ANTÉRIEURE FABRIQUÉE de `event_ai` (sans la colonne `category`) : aucune version de ce
        /// dépôt ne l'a écrit ; il tient la place de l'ancien texte qu'une version future consignerait.
        const ANTERIEUR: &str = "CREATE TRIGGER event_ai AFTER INSERT ON event BEGIN\n  INSERT INTO event_fts(rowid,message,source)\n  VALUES (new.id,new.message,new.source);\nEND";

        /// L'ensemble historique des témoins : l'ancien texte de `event_ai`, sous son nom.
        const HISTORIQUES: [(&str, &str); 1] = [("event_ai", ANTERIEUR)];
        /// Le même texte consigné sous un AUTRE nom que celui que le moteur passe (`event_ai`).
        const HISTORIQUES_SOUS_UN_AUTRE_NOM: [(&str, &str); 1] = [("event_ad", ANTERIEUR)];

        const SUR_UNE_FANTOME: &str = "index ou déclencheur posé sur une table fantôme";
        const CLASSE: &str = "classe d'instruction hors de la liste de la phase";
        const PLUSIEURS: &str = "plus d'une instruction dans la chaîne";
        const FTS5: &str = "CREATE VIRTUAL TABLE f USING fts5(v, content='t', content_rowid='id')";

        /// Un déclencheur sur la table fantôme `f_data` ; une création TEMPORAIRE ; une chaîne de deux instructions.
        const SUR_F_DATA: &str = "CREATE TRIGGER cp2_sur_fantome AFTER INSERT ON f_data BEGIN SELECT 1; END";
        const TEMPORAIRE: &str = "CREATE TEMP TRIGGER cp2_temporaire AFTER INSERT ON t BEGIN SELECT 1; END";
        const DEUX_INSTRUCTIONS: &str = "CREATE TRIGGER cp2_deux AFTER INSERT ON t BEGIN SELECT 1; END; SELECT 1";
        /// Ces trois chaînes consignées comme textes historiques, sous les noms que le moteur leur passe.
        const HORS_LISTE_CONSIGNES: [(&str, &str); 3] =
            [("cp2_sur_fantome", SUR_F_DATA), ("cp2_temporaire", TEMPORAIRE), ("cp2_deux", DEUX_INSTRUCTIONS)];

        fn texte_courant_de(nom: &str) -> String {
            reference().into_iter().find(|(n, _)| n == nom).map(|(_, t)| t).unwrap_or_else(|| panic!("{nom} est dans la référence"))
        }

        /// LES TEXTES PUBLIÉS SONT L'ENSEMBLE DE RÉFÉRENCE : couple par couple, à l'octet, sans doublon. Un texte changé dans
        /// `db/schema.sql`, la chaîne ou l'entretien rougit ce témoin ; le remettre d'accord retire l'ancien texte de la
        /// liste publiée, et c'est la garde de source qui exige alors qu'il soit consigné.
        #[test]
        fn les_textes_publies_sont_l_ensemble_de_reference() {
            let publies: std::collections::BTreeSet<(String, String)> =
                DECLENCHEURS_ET_VUES_PUBLIES.iter().map(|&(n, t)| (n.to_string(), t.to_string())).collect();
            assert_eq!(publies.len(), DECLENCHEURS_ET_VUES_PUBLIES.len(), "aucun couple publié deux fois");
            let reference = reference();
            let ecarts: Vec<String> = reference
                .symmetric_difference(&publies)
                .map(|(n, t)| format!("{} {n} :\n{t}\n", if reference.contains(&(n.clone(), t.clone())) { "RÉFÉRENCE SEULE" } else { "PUBLIÉ SEUL" }))
                .collect();
            assert!(ecarts.is_empty(), "textes publiés et ensemble de référence divergent :\n{}", ecarts.join("\n"));
        }

        /// LA MESURE DU CONSTAT : sans consignation, une archive dont `event_ai` porte le texte d'une version antérieure
        /// est refusée, dans les deux formats, sous la cause d'aujourd'hui.
        #[test]
        fn un_texte_d_une_version_anterieure_sans_consignation_est_refuse_dans_les_deux_formats() {
            assert_ne!(texte_courant_de("event_ai"), ANTERIEUR, "contrôle : le texte antérieur n'est pas le texte courant");
            refusee("cp2-c-anterieur-sans-consignation", &dump_avec_tables(&[EVENT], &[ANTERIEUR], 0xFF), hors_liste("post-DDL", ETRANGER));
            let fixture = crate::tmp_possede::TmpPossede::neuf("cp2-a-anterieur-sans-consignation-fixture");
            let charge = clair(fixture.racine().chemin(), &format!("{EVENT}; {ANTERIEUR};"));
            refusee("cp2-a-anterieur-sans-consignation", &charge, hors_liste("format ancien", ETRANGER));
        }

        /// UN TEXTE HISTORIQUE CONSIGNÉ EST ADMIS COMME LE TEXTE COURANT, dans les deux formats : la base publiée porte
        /// `event_ai` à son texte antérieur, et, à côté, `event_ad` à son texte courant.
        #[test]
        fn un_texte_historique_consigne_est_admis_comme_le_texte_courant_dans_les_deux_formats() {
            let _historiques = crate::backup::crochets_de_restauration::avec_des_textes_historiques(&HISTORIQUES);
            let event_ad = texte_courant_de("event_ad");
            let attendus: std::collections::BTreeSet<(String, String)> =
                [("event_ai".to_string(), ANTERIEUR.to_string()), ("event_ad".to_string(), event_ad.clone())].into_iter().collect();
            {
                let _tmp = crate::tmp_possede::TmpPossede::neuf("cp2-c-historique-admis");
                let racine = _tmp.racine().chemin().to_path_buf();
                let c = admise("cp2-c-historique-admis", &racine, &dump_avec_tables(&[EVENT], &[ANTERIEUR, &event_ad], 0xFF));
                assert_eq!(declencheurs_et_vues(&c), attendus, "format courant");
            }
            let _tmp = crate::tmp_possede::TmpPossede::neuf("cp2-a-historique-admis");
            let racine = _tmp.racine().chemin().to_path_buf();
            let c = admise("cp2-a-historique-admis", &racine, &clair(&racine, &format!("{EVENT}; {ANTERIEUR}; {event_ad};")));
            assert_eq!(declencheurs_et_vues(&c), attendus, "format ancien");
        }

        /// SOUS UN ENSEMBLE HISTORIQUE, TOUT AUTRE TEXTE GARDE LA CAUSE D'AUJOURD'HUI : le texte antérieur suivi d'un
        /// point-virgule ; un autre corps sous le nom `event_ai` ; le texte antérieur exact quand il est consigné sous un
        /// autre nom que celui que le moteur passe ; le texte antérieur quand l'ensemble de référence n'est pas construit.
        /// Au format ancien, l'autre corps et le texte consigné sous un autre nom.
        #[test]
        fn sous_un_ensemble_historique_tout_autre_texte_garde_la_cause_d_aujourd_hui() {
            let courant = hors_liste("post-DDL", ETRANGER);
            {
                let _historiques = crate::backup::crochets_de_restauration::avec_des_textes_historiques(&HISTORIQUES);
                let point_virgule = format!("{ANTERIEUR};");
                refusee("cp2-c-voisin-historique", &dump_avec_tables(&[EVENT], &[&point_virgule], 0xFF), &courant);
                refusee("cp2-c-autre-corps", &dump_avec_tables(&[EVENT], &[DECLENCHEUR_AU_NOM_DE_REFERENCE], 0xFF), &courant);
                let fixture = crate::tmp_possede::TmpPossede::neuf("cp2-a-autre-corps-fixture");
                let charge = clair(fixture.racine().chemin(), &format!("{EVENT}; {DECLENCHEUR_AU_NOM_DE_REFERENCE};"));
                refusee("cp2-a-autre-corps", &charge, hors_liste("format ancien", ETRANGER));
                let _sans = crate::backup::crochets_de_restauration::sans_ensemble_de_reference();
                refusee("cp2-c-sans-ensemble", &dump_avec_tables(&[EVENT], &[ANTERIEUR], 0xFF), &courant);
            }
            let _historiques = crate::backup::crochets_de_restauration::avec_des_textes_historiques(&HISTORIQUES_SOUS_UN_AUTRE_NOM);
            refusee("cp2-c-autre-nom", &dump_avec_tables(&[EVENT], &[ANTERIEUR], 0xFF), &courant);
            let fixture = crate::tmp_possede::TmpPossede::neuf("cp2-a-autre-nom-fixture");
            let charge = clair(fixture.racine().chemin(), &format!("{EVENT}; {ANTERIEUR};"));
            refusee("cp2-a-autre-nom", &charge, hors_liste("format ancien", ETRANGER));
        }

        /// UN TEXTE HISTORIQUE N'ÉLARGIT NI LA LISTE NI L'AUTORISEUR : consignées comme textes historiques, une chaîne qui
        /// pose un déclencheur sur une table fantôme, une création temporaire et une chaîne de deux instructions restent
        /// refusées sous leur propre cause, au format courant ; au format ancien, le déclencheur sur la table fantôme.
        #[test]
        fn un_texte_historique_n_elargit_ni_la_liste_ni_l_autoriseur() {
            let _historiques = crate::backup::crochets_de_restauration::avec_des_textes_historiques(&HORS_LISTE_CONSIGNES);
            refusee("cp2-c-sur-fantome", &dump(&[FTS5, SUR_F_DATA]), hors_liste("post-DDL", SUR_UNE_FANTOME));
            refusee("cp2-c-temporaire", &dump(&[TEMPORAIRE]), hors_liste("post-DDL", CLASSE));
            refusee("cp2-c-deux-instructions", &dump(&[DEUX_INSTRUCTIONS]), hors_liste("post-DDL", PLUSIEURS));
            let fixture = crate::tmp_possede::TmpPossede::neuf("cp2-a-sur-fantome-fixture");
            let charge = clair(fixture.racine().chemin(), &format!("{FTS5}; {SUR_F_DATA};"));
            refusee("cp2-a-sur-fantome", &charge, hors_liste("format ancien", SUR_UNE_FANTOME));
        }

        /// LE CROCHET SE DÉSARME EN SORTIE DE PORTÉE : le texte antérieur, admis sous lui, est ensuite refusé sur le même fil.
        #[test]
        fn le_crochet_des_textes_historiques_se_desarme_en_sortie_de_portee() {
            let charge = dump_avec_tables(&[EVENT], &[ANTERIEUR], 0xFF);
            {
                let _historiques = crate::backup::crochets_de_restauration::avec_des_textes_historiques(&HISTORIQUES);
                let _tmp = crate::tmp_possede::TmpPossede::neuf("cp2-crochet-arme");
                let racine = _tmp.racine().chemin().to_path_buf();
                let c = admise("cp2-crochet-arme", &racine, &charge);
                assert_eq!(declencheurs_et_vues(&c).len(), 1, "contrôle : le crochet armé admet le texte antérieur");
            }
            refusee("cp2-crochet-desarme", &charge, hors_liste("post-DDL", ETRANGER));
        }

        /// L'ÉCRIVAIN JUGE PAR LA MÊME RÈGLE QUE LA RESTAURATION, TEXTES HISTORIQUES COMPRIS, DANS LES DEUX FORMATS : une
        /// base de la tête dont `event_ai` porte le texte antérieur (une base née sous une version qui l'écrivait ainsi).
        /// Sans consignation, la sauvegarde omet `event_ai`, et lui seul (la restauration le refuserait). Consigné, rien
        /// n'est omis, la charge porte le texte antérieur, l'archive se restaure, et la base publiée a les déclencheurs de
        /// la source, nom et texte, `event_ai` antérieur compris. Sans entretien l'archive prend le format courant ; avec
        /// l'entretien (filtre de champs plein texte), le format ancien. Rouge si l'écrivain ne juge que contre
        /// l'ensemble de référence (`event_ai` omis alors que la restauration l'admettrait).
        #[test]
        fn l_ecrivain_garde_un_texte_historique_consigne_dans_les_deux_formats() {
            let _reglages = VERROU_ENV_PROCESSUS.read();
            for (entretien, tete) in [(false, &b"PLUMEDUMP1\n"[..]), (true, &b"SQLite format 3\0"[..])] {
                let cas = if entretien { "cp2-ecrivain-ancien" } else { "cp2-ecrivain-courant" };
                let _tmp = crate::tmp_possede::TmpPossede::neuf(cas);
                let racine = _tmp.racine().chemin().to_path_buf();
                let src = chemin(&racine, "src.db");
                let objets = {
                    let c = open_db_keyed(&src, Some(CLE)).unwrap();
                    c.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
                    assert!(crate::migrate::migrate(&c), "{cas} : contrôle, la chaîne de migrations va au bout");
                    if entretien {
                        let mut conf = std::collections::HashMap::new();
                        conf.insert("PLUME_FTS_FIELDS".to_string(), "1".to_string());
                        let _ = crate::maintenance::reconcile_index_state(&c, &conf);
                    }
                    c.execute_batch(&format!(
                        "DROP TRIGGER event_ai; {ANTERIEUR}; INSERT INTO event(ts, source, category, severity, host, message) \
                         VALUES (1000, 'sshd', 'auth', 1, 'web01', 'cp2ecrivain');"
                    ))
                    .unwrap();
                    declencheurs_et_vues(&c)
                };
                assert!(objets.contains(&("event_ai".to_string(), ANTERIEUR.to_string())), "{cas} : contrôle, event_ai antérieur");
                assert!(objets.len() >= 5, "{cas} : contrôle, les déclencheurs de la tête");
                let omis = |st: &crate::backup::BackupStats| st.objets_omis.iter().map(|o| o.nom.clone()).collect::<Vec<_>>();

                let sans = chemin(&racine, "sans-consignation.age");
                let st = crate::backup::backup_compressed(&src, &sans, Some(CLE), None).unwrap_or_else(|e| panic!("{cas} : sauvegarde : {e}"));
                assert_eq!(omis(&st), vec!["event_ai".to_string()], "{cas} : sans consignation, event_ai seul est omis");

                let _historiques = crate::backup::crochets_de_restauration::avec_des_textes_historiques(&HISTORIQUES);
                let archive = chemin(&racine, "consigne.age");
                let st = crate::backup::backup_compressed(&src, &archive, Some(CLE), None).unwrap_or_else(|e| panic!("{cas} : sauvegarde : {e}"));
                assert_eq!(omis(&st), Vec::<String>::new(), "{cas} : consigné, rien n'est omis");
                let charge = {
                    use std::io::Read;
                    let f = std::fs::File::open(&archive).unwrap();
                    let dec = age::Decryptor::new_buffered(std::io::BufReader::new(f)).unwrap();
                    let id = age::scrypt::Identity::new(age::secrecy::SecretString::from(CLE.to_string()));
                    let reader = dec.decrypt(std::iter::once(&id as &dyn age::Identity)).unwrap();
                    let mut tout = Vec::new();
                    zstd::Decoder::new(reader).unwrap().read_to_end(&mut tout).unwrap();
                    tout
                };
                assert!(charge.starts_with(tete), "{cas} : format de l'archive");
                assert!(charge.windows(ANTERIEUR.len()).any(|w| w == ANTERIEUR.as_bytes()), "{cas} : la charge porte le texte antérieur");
                let dest = chemin(&racine, "plume.db");
                crate::backup::restore_compressed(&archive, &dest, Some(CLE), false, None)
                    .unwrap_or_else(|e| panic!("{cas} : restauration refusée : {e}"));
                let dst = open_db_keyed(&dest, Some(CLE)).unwrap();
                assert_eq!(declencheurs_et_vues(&dst), objets, "{cas} : les déclencheurs publiés, nom et texte");
            }
        }

        /// UN TROISIÈME TEXTE de `event_ai`, ni le texte courant ni le texte consigné dans `HISTORIQUES`, sous le nom même
        /// que `HISTORIQUES` consigne.
        const TROISIEME: &str = "CREATE TRIGGER event_ai AFTER INSERT ON event BEGIN\n  INSERT INTO event_fts(rowid,message)\n  VALUES (new.id,new.message);\nEND";

        /// SOUS UN ENSEMBLE HISTORIQUE NON VIDE, L'ÉCRIVAIN OMET ENCORE UN TEXTE NON CONSIGNÉ, ET LE DIT, DANS LES DEUX
        /// FORMATS ; LA RESTAURATION REFUSE CE MÊME TEXTE. Le crochet pose `HISTORIQUES` (l'ancien texte de `event_ai`) ;
        /// la base de la tête porte `event_ai` à `TROISIEME`. Le nom est consigné, le couple ne l'est pas : la sauvegarde
        /// omet `event_ai`, et lui seul, le porte dans `objets_omis` et dans `omis=1` de sa ligne de résultat, et sa charge
        /// ne porte pas ce texte ; l'archive se restaure sans lui. Au format courant comme au format ancien, une archive
        /// qui porte ce texte est refusée sous la cause d'aujourd'hui. Rouge si l'écrivain admet un déclencheur par son
        /// seul nom dès qu'un texte historique le consigne (il garderait un texte que la restauration refuse).
        #[test]
        fn sous_un_ensemble_historique_l_ecrivain_omet_un_texte_non_consigne_dans_les_deux_formats() {
            let _reglages = VERROU_ENV_PROCESSUS.read();
            let _historiques = crate::backup::crochets_de_restauration::avec_des_textes_historiques(&HISTORIQUES);
            assert_ne!(texte_courant_de("event_ai"), TROISIEME, "contrôle : le troisième texte n'est pas le texte courant");
            assert!(
                HISTORIQUES.iter().any(|&(n, _)| n == "event_ai") && !HISTORIQUES.iter().any(|&(_, t)| t == TROISIEME),
                "contrôle : le nom est consigné, le texte ne l'est pas"
            );

            refusee("cp2-c-troisieme-texte", &dump_avec_tables(&[EVENT], &[TROISIEME], 0xFF), hors_liste("post-DDL", ETRANGER));
            {
                let fixture = crate::tmp_possede::TmpPossede::neuf("cp2-a-troisieme-texte-fixture");
                let charge = clair(fixture.racine().chemin(), &format!("{EVENT}; {TROISIEME};"));
                refusee("cp2-a-troisieme-texte", &charge, hors_liste("format ancien", ETRANGER));
            }

            for (entretien, tete) in [(false, &b"PLUMEDUMP1\n"[..]), (true, &b"SQLite format 3\0"[..])] {
                let cas = if entretien { "cp2-ecrivain-troisieme-ancien" } else { "cp2-ecrivain-troisieme-courant" };
                let _tmp = crate::tmp_possede::TmpPossede::neuf(cas);
                let racine = _tmp.racine().chemin().to_path_buf();
                let src = chemin(&racine, "src.db");
                let objets = {
                    let c = open_db_keyed(&src, Some(CLE)).unwrap();
                    c.execute_batch(include_str!("../../../db/schema.sql")).unwrap();
                    assert!(crate::migrate::migrate(&c), "{cas} : contrôle, la chaîne de migrations va au bout");
                    if entretien {
                        let mut conf = std::collections::HashMap::new();
                        conf.insert("PLUME_FTS_FIELDS".to_string(), "1".to_string());
                        let _ = crate::maintenance::reconcile_index_state(&c, &conf);
                    }
                    c.execute_batch(&format!(
                        "DROP TRIGGER event_ai; {TROISIEME}; INSERT INTO event(ts, source, category, severity, host, message) \
                         VALUES (1000, 'sshd', 'auth', 1, 'web01', 'cp2troisieme');"
                    ))
                    .unwrap();
                    declencheurs_et_vues(&c)
                };
                assert!(objets.contains(&("event_ai".to_string(), TROISIEME.to_string())), "{cas} : contrôle, event_ai au troisième texte");
                assert!(objets.len() >= 5, "{cas} : contrôle, les déclencheurs de la tête");

                let archive = chemin(&racine, "troisieme.age");
                let st = crate::backup::backup_compressed(&src, &archive, Some(CLE), None).unwrap_or_else(|e| panic!("{cas} : sauvegarde : {e}"));
                assert_eq!(
                    st.objets_omis,
                    vec![crate::backup::ObjetOmis { genre: crate::backup::GenreOmis::Declencheur, nom: "event_ai".to_string() }],
                    "{cas} : event_ai seul est omis, comme déclencheur"
                );
                let phrase = st.phrase_des_tailles();
                assert!(
                    phrase.contains(&format!("  omis=1 ({})", crate::backup::PHRASE_DES_OBJETS_OMIS)),
                    "{cas} : la ligne de résultat dit l'omission : {phrase}"
                );
                let charge = {
                    use std::io::Read;
                    let f = std::fs::File::open(&archive).unwrap();
                    let dec = age::Decryptor::new_buffered(std::io::BufReader::new(f)).unwrap();
                    let id = age::scrypt::Identity::new(age::secrecy::SecretString::from(CLE.to_string()));
                    let reader = dec.decrypt(std::iter::once(&id as &dyn age::Identity)).unwrap();
                    let mut tout = Vec::new();
                    zstd::Decoder::new(reader).unwrap().read_to_end(&mut tout).unwrap();
                    tout
                };
                assert!(charge.starts_with(tete), "{cas} : format de l'archive");
                assert!(!charge.windows(TROISIEME.len()).any(|w| w == TROISIEME.as_bytes()), "{cas} : la charge ne porte pas le troisième texte");
                let dest = chemin(&racine, "plume.db");
                crate::backup::restore_compressed(&archive, &dest, Some(CLE), false, None)
                    .unwrap_or_else(|e| panic!("{cas} : restauration refusée : {e}"));
                let dst = open_db_keyed(&dest, Some(CLE)).unwrap();
                let attendus: std::collections::BTreeSet<(String, String)> = objets.iter().filter(|(n, _)| n != "event_ai").cloned().collect();
                assert_eq!(declencheurs_et_vues(&dst), attendus, "{cas} : les déclencheurs publiés, event_ai excepté");
            }
        }
    }
