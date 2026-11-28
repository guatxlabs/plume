// =====================================================================================
// `P11.25-a` (`rollups.rs`, `rollup_events` et `materialize_banned_ip`) — LES DEUX RÉGLAGES DE PROFONDEUR DE REPRISE DES
// PLIAGES (`PLUME_ROLLUP_DIM_BACKFILL`, `PLUME_BANNED_IP_BACKFILL`) DISENT UNE VALEUR ILLISIBLE OU RELEVÉE AU PLANCHER.
//
// LES DÉFAUTS, LUS SUR 47b55368 : `cfg(..).parse().unwrap_or(<défaut>).max(3600)` — une valeur vide, non entière (blancs
// autour compris) ou hors de l'entier 64 bits retombait sur le défaut, et une valeur entière sous le plancher de 3600 s,
// NÉGATIVE COMPRISE, était relevée au plancher (pas au défaut), les deux sans un mot.
//
// DÉSORMAIS : l'effet est celui d'avant dans chaque cas (défaut pour l'illisible, plancher pour l'entier trop petit,
// alignement à l'heure du pliage par dimension inchangé), mais une lecture illisible ou relevée est DITE au journal une
// fois par changement de lecture, par une cause d'un vocabulaire fermé, jamais par la valeur ; le retour à une lecture
// nominale est dit une fois ; absent ou nominal, rien de neuf n'est écrit. L'état est celui du processus et propre à
// chaque réglage.
//
// Journal lu sur le stderr d'un sous-processus, lignes ENTIÈRES, phase par phase ; profondeur appliquée relue par
// l'effet du pliage sur une base neuve : la bande publiée par `rollup_events` (`hot_from - from`), les bans que
// `materialize_banned_ip` rattrape selon leur âge (relatif au watermark qu'il écrit, l'instant que la fonction a pris).
//
// LES MUTATIONS QUI LES FONT ROUGIR (variable d'environnement de mutation sous `cfg!(test)`, retirées du source avant
// le commit), chacune seule :
//  * « PROF_DIM_MUET » (le pliage par dimension ne dit plus sa lecture : le repli muet d'avant) : (h), (j) ;
//  * « PROF_BANS_MUET » (la matérialisation des bans ne dit plus sa lecture) : (i), (j) ;
//  * « PROF_REDIT » (la ligne écrite à chaque passage) : (g), (h), (i) ;
//  * « PROF_VALEUR » (la valeur écrite au journal à la place de la cause) : (h), (i), (j) ;
//  * « PROF_RELU_MUET » (le retour à une lecture nominale n'est pas dit) : (g), (h), (i) ;
//  * « PROF_NEGATIVE_DEFAUT » (une valeur négative retombe sur le défaut : l'effet change) : (f), (g), (h), (i) ;
//  * « PROF_ETAT_PARTAGE » (un seul état pour les deux réglages) : (j) ;
//  * « PROF_SANS_ALIGNEMENT » (le pliage par dimension applique 5400 tel quel, sans l'aligner à l'heure) : (h) ;
//  * « PROF_DIRE_NON_ALIGNE » (la ligne de retour dit la valeur lue, 5400, au lieu de la profondeur alignée) : (h).
//
// CE QUE CES TÉMOINS NE TIENNENT PAS : la boucle elle-même (`server::boucles_de_fond::spawn_rollup_loop`) n'est pas
// jouée, les deux fonctions sont appelées comme elle les appelle ; l'alignement à l'heure d'une valeur lisible non
// multiple de 3600 (5400 -> 3600) reste muet au premier passage nominal (seule la ligne de retour, après une lecture
// illisible ou relevée, dit la profondeur alignée) ; aucune surface de santé ne porte ces réglages.
// =====================================================================================
mod reglage_de_profondeur_de_reprise_des_pliages {
    use super::*;
    use crate::rollup_coverage::DimRollupCoverage;
    use crate::rollups::{LectureDeProfondeur, PROFONDEUR_DES_BANS, PROFONDEUR_DES_DIMENSIONS};

    const JOUR: i64 = 86400;
    const PROF_DIM: &str = "PLUME_ROLLUP_DIM_BACKFILL";
    const PROF_BANS: &str = "PLUME_BANNED_IP_BACKFILL";
    const PROF_PHASE: &str = "PROF-PHASE:";
    /// Âges des bans semés sous `recent` : dans la fenêtre plancher, dans 7200 s, dans le défaut, au-delà du défaut.
    const PROF_AGES: [(i64, &str); 4] = [(1800, "192.0.2.11"), (5400, "192.0.2.12"), (2 * JOUR, "192.0.2.13"), (10 * JOUR, "192.0.2.14")];

    const L_DIM_NON_ENTIERE: &str = "[rollup] WARN PLUME_ROLLUP_DIM_BACKFILL illisible (non entière) : ni absent, ni un entier — profondeur de reprise par défaut de 86400 s appliquée tant qu'il l'est";
    const L_DIM_VIDE: &str = "[rollup] WARN PLUME_ROLLUP_DIM_BACKFILL illisible (vide) : ni absent, ni un entier — profondeur de reprise par défaut de 86400 s appliquée tant qu'il l'est";
    const L_DIM_HORS_BORNE: &str = "[rollup] WARN PLUME_ROLLUP_DIM_BACKFILL illisible (hors de l'entier 64 bits) : ni absent, ni un entier — profondeur de reprise par défaut de 86400 s appliquée tant qu'il l'est";
    const L_DIM_SOUS: &str = "[rollup] WARN PLUME_ROLLUP_DIM_BACKFILL relevé au plancher (inférieure au plancher) : profondeur de reprise de 3600 s appliquée tant qu'il l'est";
    const L_DIM_NEGATIVE: &str = "[rollup] WARN PLUME_ROLLUP_DIM_BACKFILL relevé au plancher (négative) : profondeur de reprise de 3600 s appliquée tant qu'il l'est";
    const L_DIM_RELU_ALIGNE_3600: &str = "[rollup] PLUME_ROLLUP_DIM_BACKFILL relu : profondeur de reprise de 3600 s";
    const L_DIM_RELU_7200: &str = "[rollup] PLUME_ROLLUP_DIM_BACKFILL relu : profondeur de reprise de 7200 s";
    const L_DIM_RELU_DEFAUT: &str = "[rollup] PLUME_ROLLUP_DIM_BACKFILL relu : profondeur de reprise de 86400 s";
    const L_BANS_NON_ENTIERE: &str = "[rollup] WARN PLUME_BANNED_IP_BACKFILL illisible (non entière) : ni absent, ni un entier — profondeur de reprise par défaut de 604800 s appliquée tant qu'il l'est";
    const L_BANS_VIDE: &str = "[rollup] WARN PLUME_BANNED_IP_BACKFILL illisible (vide) : ni absent, ni un entier — profondeur de reprise par défaut de 604800 s appliquée tant qu'il l'est";
    const L_BANS_HORS_BORNE: &str = "[rollup] WARN PLUME_BANNED_IP_BACKFILL illisible (hors de l'entier 64 bits) : ni absent, ni un entier — profondeur de reprise par défaut de 604800 s appliquée tant qu'il l'est";
    const L_BANS_SOUS: &str = "[rollup] WARN PLUME_BANNED_IP_BACKFILL relevé au plancher (inférieure au plancher) : profondeur de reprise de 3600 s appliquée tant qu'il l'est";
    const L_BANS_NEGATIVE: &str = "[rollup] WARN PLUME_BANNED_IP_BACKFILL relevé au plancher (négative) : profondeur de reprise de 3600 s appliquée tant qu'il l'est";
    const L_BANS_RELU_3600: &str = "[rollup] PLUME_BANNED_IP_BACKFILL relu : profondeur de reprise de 3600 s";
    const L_BANS_RELU_DEFAUT: &str = "[rollup] PLUME_BANNED_IP_BACKFILL relu : profondeur de reprise de 604800 s";

    /// Toutes les lignes `[rollup]` de la phase (pas seulement celles du réglage : une phase nominale n'en écrit aucune).
    fn phase(stderr: &str, nom: &str) -> Vec<String> {
        let debut = stderr
            .split_once(&format!("{PROF_PHASE}{nom}\n"))
            .unwrap_or_else(|| panic!("contrôle : phase {nom} : {stderr}"))
            .1;
        let corps = debut.split_once(PROF_PHASE).map(|(c, _)| c).unwrap_or(debut);
        corps.lines().filter(|l| l.starts_with("[rollup]")).map(str::to_string).collect()
    }

    fn valeur(stdout: &str, marque: &str) -> String {
        let m = format!("{marque}:");
        let reste = stdout.split_once(&m).unwrap_or_else(|| panic!("contrôle : {m} : {stdout}")).1;
        reste.lines().next().unwrap().to_string()
    }

    fn poser_la_profondeur_de_reprise(nom: &str, v: Option<&str>) {
        match v {
            Some(v) => std::env::set_var(nom, v),
            None => std::env::remove_var(nom),
        }
    }

    /// (f) CHAQUE FORME, par la lecture que les deux pliages appellent sur la valeur de `cfg`, et la profondeur appliquée :
    /// celle d'avant (`parse().unwrap_or(défaut).max(plancher)`) pour chaque forme, négative comprise.
    #[test]
    fn f_chaque_forme_et_la_profondeur_d_avant() {
        let cas: [(&str, LectureDeProfondeur); 15] = [
            ("86400", LectureDeProfondeur::Lue(86400)),
            ("3600", LectureDeProfondeur::Lue(3600)),
            ("+7200", LectureDeProfondeur::Lue(7200)),
            ("9223372036854775807", LectureDeProfondeur::Lue(i64::MAX)),
            ("3599", LectureDeProfondeur::Relevee("inférieure au plancher")),
            ("0", LectureDeProfondeur::Relevee("inférieure au plancher")),
            ("-0", LectureDeProfondeur::Relevee("inférieure au plancher")),
            ("-1", LectureDeProfondeur::Relevee("négative")),
            ("-86400", LectureDeProfondeur::Relevee("négative")),
            ("", LectureDeProfondeur::Illisible("vide")),
            ("   ", LectureDeProfondeur::Illisible("vide")),
            (" 7200 ", LectureDeProfondeur::Illisible("non entière")),
            ("1.5", LectureDeProfondeur::Illisible("non entière")),
            ("9223372036854775808", LectureDeProfondeur::Illisible("hors de l'entier 64 bits")),
            ("-9223372036854775809", LectureDeProfondeur::Illisible("hors de l'entier 64 bits")),
        ];
        for (reglage, defaut) in [(&PROFONDEUR_DES_DIMENSIONS, 86400i64), (&PROFONDEUR_DES_BANS, 604800i64)] {
            assert_eq!((reglage.defaut, reglage.plancher), (defaut, 3600), "contrôle : défaut et plancher d'avant");
            for (brut, attendu) in cas {
                let lecture = reglage.lire(brut);
                assert_eq!(lecture, attendu, "{} = {brut:?}", reglage.nom);
                let avant = brut.parse::<i64>().unwrap_or(defaut).max(3600);
                assert_eq!(reglage.appliquee(&lecture), avant, "{} = {brut:?} : la profondeur d'avant, à l'octet", reglage.nom);
            }
            assert_eq!(reglage.lire("24h"), LectureDeProfondeur::Illisible("non entière"), "unité collée");
        }
    }

    /// (g) LA LIGNE, par sa fonction pure : dite au changement de lecture, jamais la valeur, retour dit une fois.
    #[test]
    fn g_ligne_au_changement() {
        let r = &PROFONDEUR_DES_BANS;
        let mut dernier: Option<&'static str> = None;
        let mut l = |brut: &str| {
            let lecture = r.lire(brut);
            r.ligne(&mut dernier, &lecture, r.appliquee(&lecture))
        };
        assert_eq!(l("604800"), None, "nominal au départ : rien");
        assert_eq!(l("abc").as_deref(), Some(L_BANS_NON_ENTIERE), "illisible : la ligne entière, sans la valeur");
        assert_eq!(l("xyz"), None, "même cause, autre valeur : rien");
        assert_eq!(l("").as_deref(), Some(L_BANS_VIDE), "cause neuve : dite");
        assert_eq!(l("99999999999999999999").as_deref(), Some(L_BANS_HORS_BORNE), "hors borne : dite");
        assert_eq!(l("-5").as_deref(), Some(L_BANS_NEGATIVE), "négative : relevée, dite");
        assert_eq!(l("-6"), None, "même cause : rien");
        assert_eq!(l("100").as_deref(), Some(L_BANS_SOUS), "sous le plancher : relevée, dite");
        assert_eq!(l("3600").as_deref(), Some(L_BANS_RELU_3600), "retour au nominal : dit");
        assert_eq!(l("3600"), None, "même lecture : rien");
        assert_eq!(l("7200"), None, "nominal après nominal : rien");
    }

    fn semer_les_bans(conn: &rusqlite::Connection, recent: i64) {
        for (age, ip) in PROF_AGES {
            conn.execute(
                "INSERT INTO event(ts,source,category,severity,host,message,fields,src_ip) \
                 VALUES(?1,'fail2ban','ban',3,'h','m','{\"jail\":\"sshd\"}',?2)",
                params![recent - age, ip],
            )
            .unwrap();
        }
    }

    /// (h) `PLUME_ROLLUP_DIM_BACKFILL` PAR `rollup_events`, sous-processus, une base neuve par phase : ligne entière et
    /// profondeur de la bande publiée.
    #[test]
    fn h_profondeur_des_dimensions_par_le_pliage() {
        let _env = VERROU_ENV_PROCESSUS.write();
        const ENFANT: &str = "PROF_H_ENFANT";
        if std::env::var(ENFANT).is_ok() {
            let passe = |nom: &str, v: Option<&str>| {
                poser_la_profondeur_de_reprise(PROF_DIM, v);
                let (st, _p) = sp_state(&format!("prof-h-{nom}"));
                let conn = st.db.lock();
                conn.execute(
                    "INSERT INTO event(ts,source,category,severity,host,message,fields) VALUES(?1,'web','http',1,'h','m','{\"status\":\"200\"}')",
                    params![now() - 10 * JOUR],
                )
                .unwrap();
                eprintln!("{PROF_PHASE}{nom}");
                rollup_events(&conn);
                let (from, _below, hot_from) = DimRollupCoverage::of(&conn).band().expect("contrôle : bande publiée");
                println!("PROF-H-{nom}:{}", hot_from - from);
            };
            passe("absent", None);
            passe("non_entiere_1", Some("abc"));
            passe("non_entiere_2", Some("abc"));
            passe("blancs", Some(" 7200 "));
            passe("relu_7200", Some("7200"));
            passe("sous", Some("100"));
            passe("negative", Some("-5"));
            passe("vide", Some(""));
            passe("hors_borne", Some("99999999999999999999"));
            passe("relu_5400", Some("5400"));
            passe("nominal_5400", Some("5400"));
            passe("non_entiere_3", Some("abc"));
            passe("relu_absent", None);
            passe("absent_2", None);
            eprintln!("{PROF_PHASE}fin");
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::reglage_de_profondeur_de_reprise_des_pliages::h_profondeur_des_dimensions_par_le_pliage",
            ])
            .env(ENFANT, "1")
            .env_remove(PROF_DIM)
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
        let rien = Vec::<String>::new();
        let une = |l: &str| vec![l.to_string()];
        let cas: [(&str, Vec<String>, i64); 14] = [
            ("absent", rien.clone(), 86400),
            ("non_entiere_1", une(L_DIM_NON_ENTIERE), 86400),
            ("non_entiere_2", rien.clone(), 86400),
            ("blancs", rien.clone(), 86400),
            ("relu_7200", une(L_DIM_RELU_7200), 7200),
            ("sous", une(L_DIM_SOUS), 3600),
            ("negative", une(L_DIM_NEGATIVE), 3600),
            ("vide", une(L_DIM_VIDE), 86400),
            ("hors_borne", une(L_DIM_HORS_BORNE), 86400),
            // 5400 : lisible, aligné à l'heure inférieure ; la ligne de retour dit la profondeur ALIGNÉE
            ("relu_5400", une(L_DIM_RELU_ALIGNE_3600), 3600),
            ("nominal_5400", rien.clone(), 3600),
            ("non_entiere_3", une(L_DIM_NON_ENTIERE), 86400),
            ("relu_absent", une(L_DIM_RELU_DEFAUT), 86400),
            ("absent_2", rien.clone(), 86400),
        ];
        assert!(stderr.contains(&format!("{PROF_PHASE}fin")), "contrôle : toutes les phases jouées");
        for (nom, lignes, profondeur) in cas {
            assert_eq!(phase(&stderr, nom), lignes, "{nom} : lignes [rollup] de la phase");
            assert_eq!(valeur(&stdout, &format!("PROF-H-{nom}")), profondeur.to_string(), "{nom} : profondeur de la bande");
        }
    }

    /// (i) `PLUME_BANNED_IP_BACKFILL` PAR `materialize_banned_ip`, sous-processus, une base neuve par phase : ligne entière et
    /// bans rattrapés selon leur âge relatif au watermark écrit par le passage.
    #[test]
    fn i_profondeur_des_bans_par_la_materialisation() {
        let _env = VERROU_ENV_PROCESSUS.write();
        const ENFANT: &str = "PROF_I_ENFANT";
        if std::env::var(ENFANT).is_ok() {
            let passe = |nom: &str, v: Option<&str>| {
                poser_la_profondeur_de_reprise(PROF_BANS, v);
                let (st, _p) = sp_state(&format!("prof-i-{nom}"));
                let conn = st.db.lock();
                let avant = ((now() / 3600) * 3600 - 3600).max(0);
                semer_les_bans(&conn, avant);
                eprintln!("{PROF_PHASE}{nom}");
                materialize_banned_ip(&conn);
                let wm: i64 = conn
                    .query_row("SELECT value FROM meta WHERE key='banned_ip_wm'", [], |r| r.get::<_, String>(0))
                    .unwrap()
                    .parse()
                    .unwrap();
                // pour chaque ban : son âge relatif à l'instant pris par la fonction, et s'il a été rattrapé
                let mut sortie = Vec::new();
                for (age, ip) in PROF_AGES {
                    let n: i64 = conn.query_row("SELECT COUNT(*) FROM banned_ip WHERE src_ip=?1", params![ip], |r| r.get(0)).unwrap();
                    sortie.push(format!("{}={n}", wm - (avant - age)));
                }
                println!("PROF-I-{nom}:{}", sortie.join(","));
            };
            passe("absent", None);
            passe("non_entiere_1", Some("abc"));
            passe("non_entiere_2", Some("abc"));
            passe("relu_3600", Some("3600"));
            passe("relu_3600_bis", Some("3600"));
            passe("sous", Some("100"));
            passe("negative", Some("-5"));
            passe("vide", Some(""));
            passe("hors_borne", Some("99999999999999999999"));
            passe("relu_absent", None);
            passe("nominal_7200", Some("7200"));
            // une profondeur qui n'est pas un multiple d'une heure : les bans la prennent telle quelle, sans alignement
            passe("nominal_5400", Some("5400"));
            eprintln!("{PROF_PHASE}fin");
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::reglage_de_profondeur_de_reprise_des_pliages::i_profondeur_des_bans_par_la_materialisation",
            ])
            .env(ENFANT, "1")
            .env_remove(PROF_BANS)
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
        let rien = Vec::<String>::new();
        let une = |l: &str| vec![l.to_string()];
        let cas: [(&str, Vec<String>, i64); 12] = [
            ("absent", rien.clone(), 604800),
            ("non_entiere_1", une(L_BANS_NON_ENTIERE), 604800),
            ("non_entiere_2", rien.clone(), 604800),
            ("relu_3600", une(L_BANS_RELU_3600), 3600),
            ("relu_3600_bis", rien.clone(), 3600),
            ("sous", une(L_BANS_SOUS), 3600),
            ("negative", une(L_BANS_NEGATIVE), 3600),
            ("vide", une(L_BANS_VIDE), 604800),
            ("hors_borne", une(L_BANS_HORS_BORNE), 604800),
            ("relu_absent", une(L_BANS_RELU_DEFAUT), 604800),
            ("nominal_7200", rien.clone(), 7200),
            ("nominal_5400", rien.clone(), 5400),
        ];
        assert!(stderr.contains(&format!("{PROF_PHASE}fin")), "contrôle : toutes les phases jouées");
        for (nom, lignes, profondeur) in cas {
            assert_eq!(phase(&stderr, nom), lignes, "{nom} : lignes [rollup] de la phase");
            // attendu recalculé sur les âges RELUS : rattrapé si et seulement si son âge sous `recent` tient dans la profondeur
            let lu = valeur(&stdout, &format!("PROF-I-{nom}"));
            let attendu: Vec<String> = lu
                .split(',')
                .map(|paire| {
                    let age: i64 = paire.split_once('=').unwrap().0.parse().unwrap();
                    format!("{age}={}", i64::from(age <= profondeur))
                })
                .collect();
            assert_eq!(lu, attendu.join(","), "{nom} : bans rattrapés selon la profondeur {profondeur}");
            let pris = lu.split(',').filter(|p| p.ends_with("=1")).count();
            assert!(pris >= 1 && pris <= 3, "contrôle : la fixture sépare (le plus jeune pris, le plus vieux non) : {nom} : {lu}");
        }
    }

    /// (j) LES DEUX RÉGLAGES ILLISIBLES DANS UN MÊME PROCESSUS, pour la même cause : chacun dit sa ligne (états propres).
    #[test]
    fn j_deux_reglages_deux_etats() {
        let _env = VERROU_ENV_PROCESSUS.read(); // l'enfant reçoit les réglages par son environnement
        const ENFANT: &str = "PROF_J_ENFANT";
        if std::env::var(ENFANT).is_ok() {
            let (st, _p) = sp_state("prof-j");
            let conn = st.db.lock();
            eprintln!("{PROF_PHASE}bans");
            materialize_banned_ip(&conn);
            eprintln!("{PROF_PHASE}dimensions");
            rollup_events(&conn);
            eprintln!("{PROF_PHASE}fin");
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::reglage_de_profondeur_de_reprise_des_pliages::j_deux_reglages_deux_etats",
            ])
            .env(ENFANT, "1")
            .env(PROF_BANS, "abc")
            .env(PROF_DIM, "abc")
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
        assert_eq!(phase(&stderr, "bans"), vec![L_BANS_NON_ENTIERE.to_string()], "bans : dit");
        assert_eq!(phase(&stderr, "dimensions"), vec![L_DIM_NON_ENTIERE.to_string()], "dimensions : dit, même cause que les bans");
    }
}
