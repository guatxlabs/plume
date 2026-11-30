// `P10.34-t` — inclus DANS le module `cj9_objet_au_nom_d_une_table_fantome`
// (`restauration_index_et_declencheur_sur_table_fantome.rs`) : ces témoins empruntent ses outils (`refusee`, `admise`,
// `dump`, `courant_apres`, `clair`, `hors_liste`, `code_du_moteur_seul`) par `use super::*`.

        // =============================================================================================
        // LE NOM QUE LE MOTEUR ARRÊTE AVANT L'AUTORISEUR REÇOIT LA CAUSE NOMMÉE, DANS LES DEUX FORMATS
        // (`ListeFermee::preparer_une_chaine_de_l_archive`, `nom_arrete_par_le_moteur_avant_l_autoriseur`).
        //
        // Un INDEX ou une TABLE VIRTUELLE créés après une table virtuelle sous le nom d'une table fantôme qu'elle a déjà
        // créée sont arrêtés par le moteur avant que l'autoriseur voie leur création. Le refus était déjà là, sous la
        // cause de classe ; il porte désormais la cause des objets au nom d'une table fantôme, pour chaque forme : index
        // sur une table ordinaire, index sur une AUTRE table fantôme, index au nom de SA PROPRE cible (table fantôme), table
        // virtuelle, avec ou sans `IF NOT EXISTS`. Le jugement ne se fait que sur le chemin d'échec : une restauration
        // admise ne prépare rien de plus, et le nombre de préparations du chemin d'échec est borné.
        // =============================================================================================
        mod cq1_nom_arrete_par_le_moteur {
            use super::*;

            /// Pour chaque module émis : (création, nom de la table virtuelle, une table fantôme qu'il crée, sa première
            /// colonne, une AUTRE table fantôme qu'il crée).
            fn paires() -> [(&'static str, &'static str, &'static str, &'static str, &'static str); 3] {
                [
                    (FTS5, "f", "f_data", "block", "f_docsize"),
                    (FTS4, "f4", "f4_stat", "value", "f4_segdir"),
                    (FTS3, "f3", "f3_segments", "blockid", "f3_segdir"),
                ]
            }

            /// Les formes du constat sous le nom de la table fantôme `cree` (première colonne `col`), `autre` étant une
            /// autre table fantôme du même module : (forme, nom de l'objet, sa cible, la chaîne, genre dans `sqlite_master`).
            fn formes(cree: &str, col: &str, autre: &str) -> Vec<(&'static str, String, String, String, &'static str)> {
                let maj = cree.to_ascii_uppercase();
                vec![
                    ("index-sur-t", cree.to_string(), "t".to_string(), format!("CREATE INDEX {cree} ON t(v)"), "index"),
                    ("index-sur-une-autre-fantome", autre.to_string(), cree.to_string(), format!("CREATE INDEX {autre} ON {cree}({col})"), "index"),
                    ("index-sur-elle-meme", cree.to_string(), cree.to_string(), format!("CREATE INDEX {cree} ON {cree}({col})"), "index"),
                    ("index-sur-elle-meme-autre-ecriture", maj.clone(), cree.to_string(), format!("CREATE INDEX \"{maj}\" ON \"{cree}\"({col})"), "index"),
                    ("table-virtuelle", cree.to_string(), cree.to_string(), format!("CREATE VIRTUAL TABLE {cree} USING fts4(v, content='t')"), "table"),
                    (
                        "table-virtuelle-si-absente",
                        cree.to_string(),
                        cree.to_string(),
                        format!("CREATE VIRTUAL TABLE IF NOT EXISTS {cree} USING fts4(v, content='t')"),
                        "table",
                    ),
                ]
            }

            /// Le fichier de l'ancien format où la forme suit la table virtuelle : le moteur ne laisse pas l'écrire, il
            /// est retouché par `writable_schema` (un objet `zz` créé après la table virtuelle prend le nom, la cible et
            /// le texte de la forme ; pour une table virtuelle, la ligne de la table fantôme est retirée d'abord, deux tables
            /// du même nom ne se relisant pas). Contrôle : le fichier se relit avec l'objet sous ce nom.
            fn fichier_ancien(racine: &std::path::Path, creation: &str, nom: &str, cible: &str, chaine: &str, genre: &str) -> Vec<u8> {
                let texte = chaine.replace('\'', "''");
                let ddl = if genre == "index" {
                    format!(
                        "{creation}; CREATE INDEX zz ON t(v); PRAGMA writable_schema=ON; \
                         UPDATE sqlite_master SET name = '{nom}', tbl_name = '{cible}', sql = '{texte}' WHERE name = 'zz'; \
                         PRAGMA writable_schema=OFF;"
                    )
                } else {
                    format!(
                        "{creation}; CREATE VIRTUAL TABLE zz USING fts4(v, content='t'); PRAGMA writable_schema=ON; \
                         DELETE FROM sqlite_master WHERE type = 'table' AND name = '{nom}'; \
                         UPDATE sqlite_master SET name = '{nom}', tbl_name = '{nom}', sql = '{texte}' WHERE name = 'zz'; \
                         PRAGMA writable_schema=OFF;"
                    )
                };
                let charge = clair(racine, &ddl);
                let p = chemin(racine, "relu.db");
                std::fs::write(&p, &charge).unwrap();
                let c = open_db_keyed(&p, None).unwrap();
                let lu = lignes_de(&c, &format!("SELECT type FROM sqlite_master WHERE name = '{nom}' AND type = '{genre}'"));
                drop(c);
                std::fs::remove_file(&p).unwrap();
                assert_eq!(lu, vec![format!("Text({genre:?})")], "contrôle : le fichier retouché se relit avec {genre} {nom}");
                charge
            }

            /// FORMAT COURANT : chaque forme, pour chaque module émis, est refusée sous la cause nommée. Contrôle : le
            /// moteur seul refuse la même suite (code 1), sauf la table virtuelle `IF NOT EXISTS`, qu'il tient pour faite.
            #[test]
            fn courant_chaque_forme_arretee_par_le_moteur_recoit_la_cause_nommee() {
                for (creation, vt, cree, col, autre) in paires() {
                    for (forme, _, _, chaine, _) in formes(cree, col, autre) {
                        if forme != "table-virtuelle-si-absente" {
                            assert_eq!(code_du_moteur_seul(&format!("{creation}; {chaine};")), 1, "contrôle : le moteur seul refuse {forme} ({vt})");
                        }
                        refusee(&format!("cq1-c-{vt}-{forme}"), &courant_apres(creation, vt, &chaine), hors_liste("post-DDL", NOMMEE));
                    }
                }
            }

            /// FORMAT ANCIEN : chaque forme, écrite dans le fichier après la table virtuelle, est refusée sous la cause
            /// nommée et « format ancien », avant l'export.
            #[test]
            fn ancien_chaque_forme_arretee_par_le_moteur_recoit_la_cause_nommee() {
                let _tmp = crate::tmp_possede::TmpPossede::neuf("cq1-a-fixture");
                let racine = _tmp.racine().chemin().to_path_buf();
                for (creation, vt, cree, col, autre) in paires() {
                    for (forme, nom, cible, chaine, genre) in formes(cree, col, autre) {
                        let charge = fichier_ancien(&racine, creation, &nom, &cible, &chaine, genre);
                        refusee(&format!("cq1-a-{vt}-{forme}"), &charge, hors_liste("format ancien", NOMMEE));
                    }
                }
            }

            /// RIEN DE CE QUI ÉTAIT REFUSÉ SOUS LA CLASSE SANS PRENDRE LE NOM D'UNE TABLE FANTÔME NE CHANGE DE CAUSE, dans les
            /// deux formats : un index au nom de sa propre cible ordinaire (le moteur rend le même texte, sous un nom qui
            /// n'est pas celui d'une table fantôme), un index au nom d'une table fantôme sur une table absente dont le nom
            /// n'est pas un nom candidat (aucun brouillon ne porte sa cible, et le texte du moteur parle de la cible, non du
            /// nom), un index dans le schéma temporaire, un index au nom d'une autre table de la restauration, et un index
            /// au nom de la table ordinaire `t` posé SUR une table fantôme : sa cible n'existe que sur une moitié des
            /// candidats, où le premier nom relevé est `t`, qui n'est pas celui d'une table fantôme et décide seul.
            #[test]
            fn un_refus_du_moteur_sans_nom_de_table_fantome_garde_la_cause_de_classe() {
                let cas = [
                    ("index-au-nom-de-t", "CREATE INDEX t ON t(v)"),
                    ("index-au-nom-de-t-sur-une-table-fantome", "CREATE INDEX t ON f_data(block)"),
                    ("index-au-nom-d-une-table-fantome-sur-une-table-absente", "CREATE INDEX f_data ON absente(v)"),
                    ("index-temporaire", "CREATE INDEX temp.f_data ON f_data(block)"),
                    ("index-au-nom-de-la-table-virtuelle", "CREATE INDEX f ON t(v)"),
                ];
                for (nom, chaine) in cas {
                    assert_eq!(code_du_moteur_seul(&format!("{FTS5}; {chaine};")), 1, "contrôle : le moteur seul refuse {nom}");
                    refusee(&format!("cq1-c-classe-{nom}"), &courant_apres(FTS5, "f", chaine), hors_liste("post-DDL", CLASSE));
                }
                let _tmp = crate::tmp_possede::TmpPossede::neuf("cq1-a-classe-fixture");
                let racine = _tmp.racine().chemin().to_path_buf();
                let charge = fichier_ancien(&racine, FTS5, "t", "t", "CREATE INDEX t ON t(v)", "index");
                refusee("cq1-a-classe-index-au-nom-de-t", &charge, hors_liste("format ancien", CLASSE));
            }

            /// UNE CIBLE ABSENTE DONT LE NOM EST LUI-MÊME UN NOM CANDIDAT NE RETIRE PAS LA CAUSE NOMMÉE : `f_segdir` n'est pas
            /// créée par FTS5, mais c'est un nom `<vt>_<suffixe>` de la table virtuelle `f`, donc une moitié des brouillons
            /// la porte sans porter `f_data` ; l'index y prend le nom `f_data`, celui d'une table fantôme que `f` a créée, et
            /// ce nom décide. Sur la connexion de la restauration, le moteur s'arrête sur la cible absente : le refus est le
            /// même, et la cause dit vrai (l'objet porte le nom d'une table fantôme). Sous un nom ordinaire, la même cible
            /// garde la cause de classe.
            #[test]
            fn un_index_au_nom_d_une_table_fantome_sur_un_nom_candidat_absent_recoit_la_cause_nommee() {
                let cas = [
                    ("nom-de-table-fantome", "CREATE INDEX f_data ON f_segdir(v)", NOMMEE),
                    ("nom-ordinaire", "CREATE INDEX x ON f_segdir(v)", CLASSE),
                ];
                for (nom, chaine, cause) in cas {
                    assert_eq!(code_du_moteur_seul(&format!("{FTS5}; {chaine};")), 1, "contrôle : le moteur seul refuse {nom}");
                    refusee(&format!("cq1-c-cible-candidate-{nom}"), &courant_apres(FTS5, "f", chaine), hors_liste("post-DDL", cause));
                }
            }

            /// LE TEXTE DU MOTEUR LIÉ, que la cause d'un index au nom de sa propre cible lit : préparé sur une base en
            /// mémoire où la table `s` existe, `CREATE INDEX s ON s(a)` rend ce texte, et la lecture en tire le nom, dans
            /// une autre casse et entre guillemets aussi. Si le moteur change ce texte, ce témoin rougit au lieu que la
            /// cause retombe en silence sur la classe.
            #[test]
            fn le_texte_du_moteur_lie_pour_un_index_au_nom_d_une_table_est_epingle() {
                let c = rusqlite::Connection::open_in_memory().unwrap();
                c.execute_batch("CREATE TABLE s(a); CREATE TABLE \"Autre S\"(a)").unwrap();
                for (chaine, nom) in [("CREATE INDEX s ON s(a)", "s"), ("CREATE INDEX \"AUTRE s\" ON \"Autre S\"(a)", "AUTRE s")] {
                    let erreur = c.prepare(chaine).map(|_| ()).expect_err("le moteur prépare un index au nom d'une table");
                    let texte = match &erreur {
                        rusqlite::Error::SqliteFailure(_, Some(t)) | rusqlite::Error::SqlInputError { msg: t, .. } => t.clone(),
                        autre => panic!("forme d'erreur inattendue : {autre:?}"),
                    };
                    assert_eq!(texte, format!("there is already a table named {nom}"), "texte du moteur lié");
                    assert_eq!(crate::backup::crochets_de_restauration::nom_d_index_pris_par_une_table(&erreur).as_deref(), Some(nom));
                }
            }

            /// UN TEXTE INATTENDU NE NOMME RIEN : la lecture du texte ne rend un nom que pour le texte exact du moteur ;
            /// tout autre texte (autre phrase, nom absent, phrase d'un autre conflit, préfixe déplacé) rend `None`, et la
            /// cause reste celle de classe.
            #[test]
            fn un_texte_inattendu_du_moteur_ne_nomme_rien() {
                let c = rusqlite::Connection::open_in_memory().unwrap();
                c.execute_batch("CREATE TABLE f_data(a); CREATE INDEX i ON f_data(a)").unwrap();
                for chaine in ["CREATE TABLE f_data(a)", "CREATE INDEX i ON f_data(a)", "CREATE TABLE i(a)", "CREATE INDEX j ON absente(a)"] {
                    let erreur = c.prepare(chaine).map(|_| ()).expect_err("contrôle : le moteur refuse");
                    assert_eq!(crate::backup::crochets_de_restauration::nom_d_index_pris_par_une_table(&erreur), None, "{chaine}");
                }
                let forge = |texte: &str| rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(1), Some(texte.to_string()));
                for texte in [
                    "there is already a table named ",
                    "there is already a table named",
                    "error: there is already a table named f_data",
                    "There is already a table named f_data",
                    "table f_data already exists",
                    "there is already an index named f_data",
                ] {
                    assert_eq!(crate::backup::crochets_de_restauration::nom_d_index_pris_par_une_table(&forge(texte)), None, "{texte:?}");
                }
                let autre_code = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(11), Some("there is already a table named f_data".to_string()));
                assert_eq!(crate::backup::crochets_de_restauration::nom_d_index_pris_par_une_table(&autre_code), None, "code autre que 1");
                assert_eq!(
                    crate::backup::crochets_de_restauration::nom_d_index_pris_par_une_table(&forge("there is already a table named f_data")).as_deref(),
                    Some("f_data"),
                    "contrôle : le texte exact",
                );
            }

            /// LE CHEMIN NOMINAL NE PAIE RIEN : une restauration admise avec trois tables virtuelles et des index, un refus
            /// sous une cause nommée relevée par l'autoriseur (index sur une table fantôme), et un refus de CLASSE dont
            /// l'autoriseur a vu la tête (index sur une expression qui appelle une fonction, cause choisie sans passer par
            /// le jugement d'une chaîne sans tête) ne préparent aucune chaîne sur un brouillon du jugement du nom.
            #[test]
            fn le_chemin_nominal_ne_prepare_rien_pour_juger_le_nom() {
                let avant = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom();
                let _tmp = crate::tmp_possede::TmpPossede::neuf("cq1-c-nominal");
                let racine = _tmp.racine().chemin().to_path_buf();
                let charge = dump(&[
                    sql(FTS5),
                    sql(FTS4),
                    sql(FTS3),
                    Post::Reconstruire("f"),
                    Post::Reconstruire("f4"),
                    Post::Reconstruire("f3"),
                    sql("CREATE UNIQUE INDEX t_v ON t(v)"),
                ]);
                let c = admise("cq1-c-nominal", &racine, &charge);
                assert_eq!(lignes_de(&c, "SELECT rowid FROM f WHERE f MATCH 'restauree'"), vec!["Integer(1)".to_string()], "f répond");
                refusee("cq1-c-nominal-tete-vue", &courant_apres(FTS5, "f", "CREATE INDEX i ON f_data(block)"), hors_liste("post-DDL", SUR_UNE_FANTOME));
                refusee("cq1-c-nominal-classe-tete-vue", &courant_apres(FTS5, "f", "CREATE INDEX x ON t(lower(v))"), hors_liste("post-DDL", CLASSE));
                let apres = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom();
                assert_eq!(apres - avant, 0, "le chemin nominal a préparé une chaîne pour juger le nom");
            }

            /// SANS TABLE VIRTUELLE CRÉÉE, UNE CHAÎNE SANS TÊTE NE PRÉPARE AUCUN BROUILLON : aucun nom n'y est celui d'une
            /// table fantôme, la cause de classe est rendue sans jugement. Contrôle : la même chaîne, après une table
            /// virtuelle, en prépare (la mesure lit bien ce chemin).
            #[test]
            fn sans_table_virtuelle_creee_une_chaine_sans_tete_ne_prepare_aucun_brouillon() {
                let chaine = "CREATE INDEX t ON t(v)";
                let avant = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom();
                refusee("cq1-c-sans-vt", &dump(&[sql(chaine)]), hors_liste("post-DDL", CLASSE));
                let sans_vt = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom() - avant;
                assert_eq!(sans_vt, 0, "sans table virtuelle créée : brouillons préparés");
                let avant = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom();
                refusee("cq1-c-avec-vt", &courant_apres(FTS5, "f", chaine), hors_liste("post-DDL", CLASSE));
                let avec_vt = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom() - avant;
                assert!(avec_vt > 0, "contrôle : après une table virtuelle, la même chaîne prépare des brouillons");
            }

            /// UN BROUILLON N'APPLIQUE RIEN AU PROCESSUS : une chaîne sans tête est préparée une seconde fois sur des
            /// brouillons, et un `PRAGMA` y agit DÈS LA PRÉPARATION. `soft_heap_limit` règle une limite GLOBALE au
            /// processus du démon ; préparé sur un brouillon dont l'autoriseur l'admettrait, il la poserait avant même
            /// que le refus soit rendu. L'autoriseur du brouillon refuse tout ce qui n'est pas l'écriture de
            /// `sqlite_master` d'une création : après la restauration refusée, la limite n'a pas bougé. La limite de
            /// référence est lue après une restauration refusée sans `PRAGMA` (l'ouverture d'une base par le démon pose
            /// `hard_heap_limit`, qui abaisse aussi la limite douce). Contrôle : la chaîne a bien été préparée sur des
            /// brouillons.
            #[test]
            fn un_brouillon_n_applique_aucun_reglage_global_au_processus() {
                const LIMITE: i64 = 987_654_321;
                // SAFETY : `sqlite3_soft_heap_limit64` avec un argument négatif lit la limite sans la changer.
                let lire = || unsafe { rusqlite::ffi::sqlite3_soft_heap_limit64(-1) };
                refusee("cq1-c-brouillon-reference", &courant_apres(FTS5, "f", "CREATE INDEX t ON t(v)"), hors_liste("post-DDL", CLASSE));
                let avant = lire();
                assert_ne!(avant, LIMITE, "contrôle : la limite de départ diffère de celle que porte l'archive");
                let preparees = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom();
                refusee("cq1-c-brouillon-pragma", &courant_apres(FTS5, "f", &format!("PRAGMA soft_heap_limit={LIMITE}")), hors_liste("post-DDL", CLASSE));
                let apres = lire();
                if apres != avant {
                    // SAFETY : remet la limite globale lue au départ, pour les autres témoins du processus.
                    unsafe { rusqlite::ffi::sqlite3_soft_heap_limit64(avant) };
                }
                assert_eq!(apres, avant, "la préparation sur un brouillon a changé la limite globale du processus");
                let faites = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom() - preparees;
                assert!(faites > 0, "contrôle : la chaîne a été préparée sur des brouillons");
            }

            /// LA VOIE DE CHAQUE FORME, FORMAT COURANT, comptée en brouillons préparés pour une table virtuelle FTS5 (neuf
            /// noms candidats, au plus 1 + 2 × 4 = 9 brouillons) : l'index sur une table ordinaire et la table virtuelle
            /// sont relevés sur le premier (les tables de la restauration) ; l'index sur une autre table fantôme, sur une
            /// moitié des candidats, avant la fin ; seul l'index au nom de sa propre cible parcourt les neuf sans rien
            /// relever, et sa cause vient du texte du moteur.
            #[test]
            fn chaque_forme_est_tranchee_par_un_brouillon_sauf_l_index_au_nom_de_sa_propre_cible() {
                for (forme, chaine, voie) in [
                    ("index-sur-t", "CREATE INDEX f_data ON t(v)", 1..=1),
                    ("table-virtuelle", "CREATE VIRTUAL TABLE f_data USING fts4(v, content='t')", 1..=1),
                    ("table-virtuelle-si-absente", "CREATE VIRTUAL TABLE IF NOT EXISTS f_data USING fts4(v, content='t')", 1..=1),
                    ("index-sur-une-autre-fantome", "CREATE INDEX f_docsize ON f_data(block)", 2..=8),
                    ("index-sur-elle-meme", "CREATE INDEX f_data ON f_data(block)", 9..=9),
                ] {
                    let avant = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom();
                    refusee(&format!("cq1-c-voie-{forme}"), &courant_apres(FTS5, "f", chaine), hors_liste("post-DDL", NOMMEE));
                    let faites = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom() - avant;
                    // `refusee` joue la restauration deux fois (destination absente, puis présente).
                    assert!(faites % 2 == 0 && voie.contains(&(faites / 2)), "{forme} : {faites} brouillons pour deux restaurations, attendu {voie:?} par restauration");
                }
            }

            /// LA BORNE DU CHEMIN D'ÉCHEC : pour `n` tables virtuelles créées, le jugement prépare la chaîne sur au plus
            /// 1 + 2 × ⌈log2(9 n)⌉ brouillons (un pour les tables de la restauration, deux par bit du rang des noms de tables
            /// fantômes candidats, neuf suffixes par table virtuelle), jamais sur la connexion de la restauration. Mesuré
            /// sur une chaîne qui parcourt tous les brouillons sans rien relever (index au nom de sa propre cible
            /// ordinaire), et sur un index au nom de sa propre cible fantôme, qui les parcourt aussi avant le texte.
            #[test]
            fn le_chemin_d_echec_prepare_un_nombre_borne_de_brouillons() {
                for n in [1usize, 2, 8] {
                    let virtuelles: Vec<String> = (0..n).map(|i| format!("CREATE VIRTUAL TABLE g{i} USING fts5(v, content='t', content_rowid='id')")).collect();
                    let candidats = 9 * n;
                    let bits = (usize::BITS - (candidats - 1).leading_zeros()) as u32;
                    let borne = 1 + 2 * bits;
                    for (forme, chaine) in [("ordinaire", "CREATE INDEX t ON t(v)".to_string()), ("fantome", "CREATE INDEX g0_data ON g0_data(block)".to_string())] {
                        let mut post: Vec<Post> = virtuelles.iter().map(|v| sql(v)).collect();
                        post.push(sql(&chaine));
                        let attendue = if forme == "ordinaire" { CLASSE } else { NOMMEE };
                        let avant = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom();
                        refusee(&format!("cq1-c-borne-{n}-{forme}"), &dump(&post), hors_liste("post-DDL", attendue));
                        let faites = crate::backup::crochets_de_restauration::preparations_du_jugement_du_nom() - avant;
                        // `refusee` joue la restauration deux fois (destination absente, puis présente).
                        assert_eq!(faites, 2 * borne, "{n} table(s) virtuelle(s), {forme} : brouillons préparés");
                    }
                }
            }
        }
