// =====================================================================================
// `P10.31-j` (reste de la vague CV) — LES TEXTES SERVIS PAR LES MÉTRIQUES, LA SANTÉ ET LE PAQUET DE DIAGNOSTIC NE PORTENT
// NI CHEMIN, NI TEXTE DU SYSTÈME, NI TEXTE DU MOTEUR.
//
// Surfaces jugées : `/metrics`, `/api/system/metrics` et `/api/system/health` servis à un lecteur non administrateur, et
// le paquet de diagnostic servi à l'administrateur d'un tenant, en MODE MULTI-TENANT : le tenant B porte la panne, le
// lecteur et l'administrateur du tenant A ne doivent rien en recevoir (ni le marqueur, ni le chemin, ni le nom de B), et
// le lecteur de B reçoit la classe de cause et une phrase fixe. Le marqueur est posé dans le texte de l'erreur (table
// retirée lue par une vue, déclencheur qui lève un texte, refus de l'autorisateur) ou dans le chemin (répertoire du
// tenant, racine fabriquée). Le journal est lu sur la sortie d'erreur d'un processus enfant.
//
// CE QU'ILS TIENNENT, un témoin par site ou par paire de sites que la même panne déclenche :
//   * `tsd_disque_et_taille_…` — l'usage disque (`statvfs` du répertoire de la base) et la taille de la base, composant
//     `store` et `db.size_bytes` ;
//   * `tsd_comptes_…` — les trois comptes lus en base (règles actives, débit de la dernière heure, alertes ouvertes) ;
//   * `tsd_niveaux_fts_et_destinations_…` — les niveaux de l'index plein-texte (composant `store`) et l'état des
//     destinations (composant `forwarder`) ;
//   pour ces sites, lus sur la base du LECTEUR, le mémo est PAR BASE : B seule cassée, lue en alternance avec A saine,
//   une ligne pour B ; A cassée à son tour, une ligne pour A seule ; B remise et lue, aucune ligne ; B recassée, une ligne
//   de plus pour B seule (la rechute est dite).
//   * `tsd_processus_et_hote_…` — la mesure processeur et mémoire et l'identité de l'hôte (états du processus, mémo du
//     processus) : une ligne par cause pour plusieurs lectures, aucune après le retour, une de nouveau à la rechute ;
//   * `tsd_dernieres_causes_…` — les ventilations de processus servies avec leur dernière cause (événements d'accès,
//     traces d'accès opérateur, envois d'alerte, gestes de fond), la phrase du composant `detection` et la ventilation de
//     la base : la classe fermée ou une phrase fixe est servie, le texte est sur la ligne de journal de chaque occurrence ;
//   * `tsd_catalogue_et_nombre_de_destinations_…` — les branches que la panne par l'autorisateur du témoin des niveaux ne
//     joue pas : catalogue non lu (destinations et niveaux), nombre de destinations non lu ; phrase servie en entier, une
//     ligne par panne, et la rechute dite après un retour par une table ABSENTE puis par une table VIDE ;
//   * `tsd_banni_pass_relecture_…` — la relecture de « Banni / Pass » après un semis muet : sa ligne `[seed]` porte le
//     texte du moteur que le compte des gestes de fond ne sert plus.
//
// MUTANTS (posés sous `cfg!(test)` par `VERIF_MUT`, retirés avant l'index), chacun vu ROUGE seul à l'assertion visée :
// par site, un qui remet le texte dans ce qui est servi, un qui retire la ligne de journal ; pour un mémo par base, un qui
// le rend global ; pour chaque mémo, un qui n'oublie jamais.
//
// CE QU'ILS NE TIENNENT PAS : le contrôle d'accès des routes (gestionnaires appelés avec l'identité du lecteur).
// =====================================================================================
mod textes_servis_derniers_sans_chemin_ni_texte_du_moteur {
    use super::*;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use serde_json::Value;

    const TSD_MARQUEUR: &str = "tsd_marqueur_cw1";
    const TSD_PHASE: &str = "TSD-PHASE ";
    const TSD_FIN: &str = "TSD-ENFANT-AU-BOUT";
    const TSD_BASE: &str = "TSD-BASE ";
    const TSD_A: &str = "tsd-tenant-a";
    const TSD_B: &str = "tsd-tenant-b";
    /// Les phrases attendues, écrites ici en entier (un témoin qui les relirait dans le code jugerait le code par
    /// lui-même).
    const TSD_DETAIL: &str = "[plume] détail au seul journal : ";
    const TSD_SYSTEME: &str = "chemin et texte du système au seul journal du démon";
    const TSD_MOTEUR: &str = "texte du moteur au seul journal du démon";
    const TSD_CAUSE_SERVIE: &str = "cause au seul journal du démon";

    async fn tsd_corps(r: axum::response::Response) -> String {
        let octets = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("corps lisible");
        String::from_utf8_lossy(&octets).into_owned()
    }

    /// Les arguments qui ré-exécutent ce binaire de test sur le seul témoin `nom`.
    fn tsd_arguments(nom: &str) -> Vec<String> {
        ["--exact", "--nocapture", "--test-threads=1"]
            .iter()
            .map(|a| a.to_string())
            .chain(std::iter::once(format!("tests::textes_servis_derniers_sans_chemin_ni_texte_du_moteur::{nom}")))
            .collect()
    }

    /// La sortie d'erreur d'un enfant sorti en 0 et allé jusqu'au bout.
    fn tsd_issue_de_l_enfant(sortie: std::process::Output) -> String {
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "l'enfant a échoué : {stdout}\n{stderr}");
        // Un filtre qui ne désigne plus aucun test sort aussi en 0 : la marque prouve que l'enfant a joué le corps.
        assert!(stdout.contains(TSD_FIN), "instrument : l'enfant n'a pas joué le témoin jusqu'au bout : {stdout}\n{stderr}");
        stderr
    }

    /// La valeur `nom` dite par l'enfant (`TSD-BASE nom=valeur`).
    fn tsd_dit_par_l_enfant(stderr: &str, nom: &str) -> String {
        let prefixe = format!("{TSD_BASE}{nom}=");
        stderr
            .lines()
            .find_map(|l| l.strip_prefix(&prefixe))
            .unwrap_or_else(|| panic!("instrument : {nom} non dit par l'enfant : {stderr}"))
            .to_string()
    }

    /// Les lignes de la phase `nom` qui commencent par `prefixe`.
    fn tsd_lignes(stderr: &str, nom: &str, prefixe: &str) -> Vec<String> {
        let debut = stderr.split_once(&format!("{TSD_PHASE}{nom}\n")).unwrap_or_else(|| panic!("instrument : phase {nom} absente : {stderr}")).1;
        let corps = debut.split_once(TSD_PHASE).map(|(c, _)| c).unwrap_or(debut);
        corps.lines().filter(|l| l.starts_with(prefixe)).map(str::to_string).collect()
    }

    fn tsd_au(nom: &str, role: &str, tenant: &str) -> AuthUser {
        AuthUser { name: nom.into(), role: role.into(), tenant: tenant.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None }
    }

    /// Ce que servent `/metrics`, `/api/system/metrics` et `/api/system/health` au lecteur, et le paquet de diagnostic à
    /// l'administrateur : (route, corps), dans cet ordre.
    async fn tsd_servis(st: &AppState, lecteur: &AuthUser, admin: &AuthUser) -> Vec<(&'static str, String)> {
        let prom = tsd_corps(crate::handlers::system::metrics_endpoint(State(st.clone())).await).await;
        let json = serde_json::to_string(&crate::handlers::system::system_metrics(State(st.clone()), Extension(lecteur.clone())).await.0).expect("JSON servi");
        let sante = serde_json::to_string(&crate::handlers::system::system_health(State(st.clone()), Extension(lecteur.clone())).await.0).expect("JSON servi");
        let diag = tsd_corps(crate::handlers::system::system_diag(State(st.clone()), Extension(admin.clone())).await).await;
        vec![("/metrics", prom), ("/api/system/metrics", json), ("/api/system/health", sante), ("/api/system/diag", diag)]
    }

    fn tsd_rien_ne_fuit(servis: &[(&str, String)], interdits: &[&str]) {
        for (route, corps) in servis {
            for i in interdits {
                assert!(!corps.contains(i), "{route} sert « {i} » : {corps}");
            }
        }
    }

    fn tsd_json(servis: &[(&str, String)], route: &str) -> Value {
        let corps = &servis.iter().find(|(r, _)| *r == route).unwrap_or_else(|| panic!("instrument : {route} servie")).1;
        serde_json::from_str(corps).expect("JSON servi")
    }

    fn tsd_composant(sante: &Value, nom: &str) -> Value {
        sante["components"].as_array().and_then(|c| c.iter().find(|v| v["component"] == nom)).cloned().unwrap_or_else(|| panic!("instrument : composant {nom} : {sante}"))
    }

    /// `table` remplacée par une vue sur une table retirée : sa lecture échoue, et le texte du moteur nomme le marqueur.
    fn tsd_casser(conn: &Connection, table: &str) {
        conn.execute_batch(&format!(
            "PRAGMA legacy_alter_table=ON; ALTER TABLE {table} RENAME TO tsd_{table}_garde; CREATE TABLE {TSD_MARQUEUR}(x INTEGER); \
             CREATE VIEW {table} AS SELECT * FROM {TSD_MARQUEUR}; DROP TABLE {TSD_MARQUEUR}; PRAGMA legacy_alter_table=OFF;"
        ))
        .expect("fixture : table rendue illisible");
    }

    fn tsd_remettre(conn: &Connection, table: &str) {
        conn.execute_batch(&format!("PRAGMA legacy_alter_table=ON; DROP VIEW {table}; ALTER TABLE tsd_{table}_garde RENAME TO {table}; PRAGMA legacy_alter_table=OFF;")).expect("fixture : table remise");
    }

    /// Un état multi-tenant à deux tenants, créés par la route du super-administrateur, et un spool présent et vide.
    async fn tsd_mode1_a_et_b() -> (AppState, crate::tmp_possede::TmpPossede, crate::tmp_possede::TmpPossede) {
        let (mut st, dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "tsd-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for t in [TSD_A, TSD_B] {
            let r = crate::tenants::tenant_create(
                State(st.clone()),
                crate::secret_des_gestes::presente_de_test(),
                Extension(super_admin.clone()),
                Json(json!({ "id": t, "name": t, "admin": format!("{t}-adm") })),
            )
            .await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }
        let spool = crate::tmp_possede::TmpPossede::neuf("tsd-spool");
        st.spool = Arc::new(spool.racine().as_str().to_string());
        (st, dir, spool)
    }

    /// Les quatre identités : lecteur et administrateur de A, lecteur et administrateur de B.
    fn tsd_identites() -> (AuthUser, AuthUser, AuthUser, AuthUser) {
        (
            tsd_au("tsd-lecteur-a", "viewer", TSD_A),
            tsd_au("tsd-adm-a", "admin", TSD_A),
            tsd_au("tsd-lecteur-b", "viewer", TSD_B),
            tsd_au("tsd-adm-b", "admin", TSD_B),
        )
    }

    /// Le scénario commun des sites lus sur la base du lecteur, joué dans l'enfant : `casser(base)` et `remettre(base)`
    /// posent et lèvent la panne sur la base d'un tenant. Phases : `b_seule` (B cassée, B et A lus en alternance deux
    /// fois), `deux_bases` (A cassée aussi, trois alternances), `retour_b` (B remise, lue une fois), `rechute_b` (B
    /// recassée, deux alternances). Rend tout ce qui a été servi à A (lecteur et administrateur) et à B.
    async fn tsd_scenario_par_base(
        st: &AppState,
        casser: &dyn Fn(&str),
        remettre: &dyn Fn(&str),
    ) -> (Vec<(&'static str, String)>, Vec<(&'static str, String)>) {
        let (lecteur_a, admin_a, lecteur_b, admin_b) = tsd_identites();
        let (base_a, base_b) = (crate::state::req_db_path(st, &lecteur_a), crate::state::req_db_path(st, &lecteur_b));
        assert_ne!(base_a, base_b, "instrument : deux bases distinctes");
        eprintln!("{TSD_BASE}a={base_a}");
        eprintln!("{TSD_BASE}b={base_b}");
        let (mut servi_a, mut servi_b) = (Vec::new(), Vec::new());
        eprintln!("{TSD_PHASE}b_seule");
        casser(&base_b);
        for _ in 0..2 {
            servi_b.extend(tsd_servis(st, &lecteur_b, &admin_b).await);
            servi_a.extend(tsd_servis(st, &lecteur_a, &admin_a).await);
        }
        eprintln!("{TSD_PHASE}deux_bases");
        casser(&base_a);
        for _ in 0..3 {
            servi_a.extend(tsd_servis(st, &lecteur_a, &admin_a).await);
            servi_b.extend(tsd_servis(st, &lecteur_b, &admin_b).await);
        }
        eprintln!("{TSD_PHASE}retour_b");
        remettre(&base_b);
        let _ = tsd_servis(st, &lecteur_b, &admin_b).await;
        eprintln!("{TSD_PHASE}rechute_b");
        casser(&base_b);
        for _ in 0..2 {
            servi_b.extend(tsd_servis(st, &lecteur_b, &admin_b).await);
            servi_a.extend(tsd_servis(st, &lecteur_a, &admin_a).await);
        }
        eprintln!("{TSD_PHASE}fin");
        remettre(&base_a);
        remettre(&base_b);
        (servi_a, servi_b)
    }

    /// Les lignes d'un site lu par base, jugées phase par phase : une pour B, puis une pour A seule, aucune au retour de
    /// B, une de plus pour B seule à sa rechute. `ligne(base)` est la ligne attendue pour une base.
    fn tsd_lignes_par_base(stderr: &str, prefixe: &str, ligne: &dyn Fn(&str) -> String) {
        let (base_a, base_b) = (tsd_dit_par_l_enfant(stderr, "a"), tsd_dit_par_l_enfant(stderr, "b"));
        // Seules les lignes des deux tenants comptent : la base opérateur du montage, sans fichier, a sa propre ligne.
        let des_tenants = |phase: &str| -> Vec<String> {
            tsd_lignes(stderr, phase, prefixe)
                .into_iter()
                .filter(|l| l.starts_with(&format!("{prefixe}{base_a} ")) || l.starts_with(&format!("{prefixe}{base_b} ")))
                .collect()
        };
        assert_eq!(
            des_tenants("b_seule"),
            vec![ligne(base_b.as_str())],
            "B seule cassée, lue en alternance avec A saine : UNE ligne, celle de B (la lecture saine de A n'oublie pas B)\n{stderr}"
        );
        assert_eq!(
            des_tenants("deux_bases"),
            vec![ligne(base_a.as_str())],
            "A cassée à son tour, six lectures alternées : UNE ligne de plus, celle de A (chaque base a son mémo)\n{stderr}"
        );
        assert!(des_tenants("retour_b").is_empty(), "B remise et lue : aucune ligne\n{stderr}");
        assert_eq!(
            des_tenants("rechute_b"),
            vec![ligne(base_b.as_str())],
            "B recassée : sa panne est dite de nouveau, une fois, pour elle seule\n{stderr}"
        );
    }

    // ---------------------------------------------------------------- l'usage disque et la taille de la base

    const TSD_DISQUE_ENFANT: &str = "TSD_ENFANT_DISQUE_ET_TAILLE";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant : la panne est le répertoire du tenant renommé (la connexion
    /// ouverte reste servie) : `statvfs` du répertoire et `stat` de la base échouent, le chemin du tenant entre dans le
    /// texte. (1) Rien de ce qui est servi à A ne porte le répertoire de B ni le nom de B ; rien de ce qui est servi à B ne
    /// porte son répertoire. (2) B lit les phrases fixes : `store.detail`, `store.disk_used_pct_detail`,
    /// `store.db_size_bytes_detail`, `db.size_bytes_detail`. (3) Au journal, pour chacun des deux sites, les lignes par
    /// base de `tsd_lignes_par_base`, avec le chemin et le texte du système.
    #[tokio::test]
    async fn tsd_disque_et_taille_ni_chemin_ni_texte_du_systeme_servis_memo_par_base() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSD_DISQUE_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tsd_arguments("tsd_disque_et_taille_ni_chemin_ni_texte_du_systeme_servis_memo_par_base"))
                .env(TSD_DISQUE_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tsd_issue_de_l_enfant(sortie);
            let repertoire = |base: &str| std::path::Path::new(base).parent().expect("répertoire du tenant").to_string_lossy().into_owned();
            tsd_lignes_par_base(&stderr, &format!("{TSD_DETAIL}usage disque de la base "), &|base| {
                format!("{TSD_DETAIL}usage disque de la base {base} : statvfs({}) : usage disque indisponible", repertoire(base))
            });
            tsd_lignes_par_base(&stderr, &format!("{TSD_DETAIL}taille de la base "), &|base| {
                format!("{TSD_DETAIL}taille de la base {base} : {base} : No such file or directory (os error 2)")
            });
            return;
        }
        let (st, _dir, _spool) = tsd_mode1_a_et_b().await;
        let repertoire = |base: &str| std::path::Path::new(base).parent().expect("répertoire du tenant").to_path_buf();
        let garde = |base: &str| std::path::PathBuf::from(format!("{}.tsd-garde", repertoire(base).display()));
        let casser = |base: &str| std::fs::rename(repertoire(base), garde(base)).expect("fixture : répertoire du tenant renommé");
        let remettre = |base: &str| {
            if garde(base).exists() {
                std::fs::rename(garde(base), repertoire(base)).expect("fixture : répertoire du tenant remis");
            }
        };
        let (servi_a, servi_b) = tsd_scenario_par_base(&st, &casser, &remettre).await;
        let lecteur_b = tsd_identites().2;
        let rep_b = repertoire(&crate::state::req_db_path(&st, &lecteur_b)).to_string_lossy().into_owned();
        tsd_rien_ne_fuit(&servi_a, &[rep_b.as_str(), TSD_B]);
        tsd_rien_ne_fuit(&servi_b, &[rep_b.as_str()]);
        let disque = format!("statvfs du répertoire de la base en échec ({TSD_SYSTEME})");
        let taille = format!("taille de la base non lue ({TSD_SYSTEME})");
        let store = tsd_composant(&tsd_json(&servi_b, "/api/system/health"), "store");
        assert_eq!(store["disk_used_pct_detail"], json!(disque), "B : l'usage disque, phrase fixe : {store}");
        assert!(store["detail"].as_str().unwrap_or_default().starts_with(&format!("usage disque NON LISIBLE ({disque}) : ")), "B : le détail du composant : {store}");
        assert_eq!(store["db_size_bytes_detail"], json!(taille), "B : la taille, phrase fixe : {store}");
        let json_b = tsd_json(&servi_b, "/api/system/metrics");
        assert_eq!(json_b["db"]["size_bytes_detail"], json!(taille), "B : la taille servie par les métriques : {json_b}");
        assert_eq!(json_b["db"]["size_bytes_cause"], json!("source_absente"), "B : la classe est gardée : {json_b}");
        println!("{TSD_FIN}");
    }

    // ---------------------------------------------------------------- les trois comptes lus en base

    const TSD_COMPTES_ENFANT: &str = "TSD_ENFANT_COMPTES";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant : la panne est `rule`, `event_rollup` et `alert` remplacées par
    /// des vues sur une table retirée (marqueur dans le texte du moteur). (1) Rien de ce qui est servi à A ne porte le
    /// marqueur ni le nom de B ; rien de ce qui est servi à B ne porte le marqueur. (2) B lit les phrases fixes :
    /// `events_1h_detail`, `alerts_open_detail` des métriques, `enabled_rules_detail` du composant `detection`. (3) Au
    /// journal, pour chacun des trois comptes, les lignes par base de `tsd_lignes_par_base`, avec le texte du moteur.
    #[tokio::test]
    async fn tsd_comptes_lus_en_base_ni_texte_du_moteur_servi_memo_par_base() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSD_COMPTES_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tsd_arguments("tsd_comptes_lus_en_base_ni_texte_du_moteur_servi_memo_par_base"))
                .env(TSD_COMPTES_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tsd_issue_de_l_enfant(sortie);
            for quoi in ["nombre de règles actives", "débit d'ingest de la dernière heure (event_rollup)", "nombre d'alertes ouvertes (alert)"] {
                tsd_lignes_par_base(&stderr, &format!("{TSD_DETAIL}{quoi} de la base "), &|base| {
                    format!("{TSD_DETAIL}{quoi} de la base {base} : no such table: main.{TSD_MARQUEUR}")
                });
            }
            return;
        }
        let (st, _dir, _spool) = tsd_mode1_a_et_b().await;
        let tables = ["rule", "event_rollup", "alert"];
        let base_de = |chemin: &str| {
            let (lecteur_a, _, lecteur_b, _) = tsd_identites();
            if crate::state::req_db_path(&st, &lecteur_a) == chemin { crate::state::req_db(&st, &lecteur_a) } else { crate::state::req_db(&st, &lecteur_b) }
        };
        let casser = |chemin: &str| {
            let h = base_de(chemin);
            let c = h.lock();
            for t in tables {
                tsd_casser(&c, t);
            }
        };
        let remettre = |chemin: &str| {
            let h = base_de(chemin);
            let c = h.lock();
            for t in tables {
                if c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='view' AND name=?1", params![t], |r| r.get::<_, i64>(0)).unwrap_or(0) == 1 {
                    tsd_remettre(&c, t);
                }
            }
        };
        let (servi_a, servi_b) = tsd_scenario_par_base(&st, &casser, &remettre).await;
        tsd_rien_ne_fuit(&servi_a, &[TSD_MARQUEUR, TSD_B]);
        tsd_rien_ne_fuit(&servi_b, &[TSD_MARQUEUR]);
        let json_b = tsd_json(&servi_b, "/api/system/metrics");
        assert_eq!(
            json_b["ingest"]["events_1h_detail"],
            json!(format!("débit d'ingest de la dernière heure (event_rollup) NON LU ({TSD_MOTEUR}) : ce n'est PAS « aucun événement ingéré »")),
            "B : le débit, phrase fixe : {json_b}"
        );
        assert_eq!(
            json_b["alerts_open_detail"],
            json!(format!("nombre d'alertes ouvertes (alert) NON LU ({TSD_MOTEUR}) : ce n'est PAS « aucune alerte ouverte »")),
            "B : les alertes ouvertes, phrase fixe : {json_b}"
        );
        let detection = tsd_composant(&tsd_json(&servi_b, "/api/system/health"), "detection");
        assert_eq!(
            detection["enabled_rules_detail"],
            json!(format!("nombre de règles actives NON LU ({TSD_MOTEUR}) : ce n'est PAS « zéro règle active »")),
            "B : les règles actives, phrase fixe : {detection}"
        );
        println!("{TSD_FIN}");
    }

    // ---------------------------------------------------------------- les niveaux FTS et l'état des destinations

    const TSD_FTS_ENFANT: &str = "TSD_ENFANT_NIVEAUX_FTS_ET_DESTINATIONS";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant : la panne est un autorisateur posé sur la connexion du tenant,
    /// qui refuse la lecture de la structure de l'index plein-texte (`…_fts_data`) et celle de `destination.enabled` (une
    /// destination configurée) ; le texte du moteur nomme la table et la colonne refusées. (1) Rien de ce qui est servi à
    /// A ne porte ce texte ni le nom de B ; rien de ce qui est servi à B ne le porte. (2) B lit les phrases fixes :
    /// `store.fts_levels_detail` et le détail du composant `forwarder`. (3) Au journal, pour chacun des deux sites, les
    /// lignes par base de `tsd_lignes_par_base`, avec le texte du moteur.
    #[tokio::test]
    async fn tsd_niveaux_fts_et_destinations_ni_texte_du_moteur_servi_memo_par_base() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSD_FTS_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tsd_arguments("tsd_niveaux_fts_et_destinations_ni_texte_du_moteur_servi_memo_par_base"))
                .env(TSD_FTS_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tsd_issue_de_l_enfant(sortie);
            let fts = tsd_dit_par_l_enfant(&stderr, "fts");
            tsd_lignes_par_base(&stderr, &format!("{TSD_DETAIL}niveaux de l'index plein-texte de la base "), &|base| {
                format!("{TSD_DETAIL}niveaux de l'index plein-texte de la base {base} : structure de `{fts}` non lue : access to {fts}_data.block is prohibited")
            });
            tsd_lignes_par_base(&stderr, &format!("{TSD_DETAIL}état des destinations de la base "), &|base| {
                format!("{TSD_DETAIL}état des destinations de la base {base} : nombre de destinations en erreur : access to destination.enabled is prohibited")
            });
            return;
        }
        let (st, _dir, _spool) = tsd_mode1_a_et_b().await;
        let (lecteur_a, _, lecteur_b, _) = tsd_identites();
        // Le premier index plein-texte du catalogue (celui que la mesure lit en premier) : c'est sa structure qui est refusée.
        let fts: String = crate::state::req_db(&st, &lecteur_b)
            .lock()
            .query_row(
                "SELECT name FROM sqlite_master WHERE type='table' AND lower(sql) LIKE 'create virtual table%' \
                 AND lower(sql) LIKE '%using fts5%' ORDER BY name LIMIT 1",
                [],
                |r| r.get(0),
            )
            .expect("fixture : un index plein-texte");
        eprintln!("{TSD_BASE}fts={fts}");
        for au in [&lecteur_a, &lecteur_b] {
            crate::state::req_db(&st, au)
                .lock()
                .execute("INSERT INTO destination(name,enabled,last_error) VALUES('tsd-d',1,NULL)", [])
                .expect("fixture : une destination");
        }
        let base_de = |chemin: &str| {
            if crate::state::req_db_path(&st, &lecteur_a) == chemin { crate::state::req_db(&st, &lecteur_a) } else { crate::state::req_db(&st, &lecteur_b) }
        };
        let donnees = format!("{fts}_data");
        let casser = |chemin: &str| {
            let refusee = donnees.clone();
            base_de(chemin).lock().authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Read { table_name, .. } if table_name == refusee => Authorization::Deny,
                AuthAction::Read { table_name: "destination", column_name: "enabled" } => Authorization::Deny,
                _ => Authorization::Allow,
            }));
        };
        let remettre = |chemin: &str| base_de(chemin).lock().authorizer::<fn(AuthContext<'_>) -> Authorization>(None);
        let (servi_a, servi_b) = tsd_scenario_par_base(&st, &casser, &remettre).await;
        let refus = format!("{fts}_data");
        tsd_rien_ne_fuit(&servi_a, &[refus.as_str(), "destination.enabled", "is prohibited", TSD_B]);
        tsd_rien_ne_fuit(&servi_b, &[refus.as_str(), "destination.enabled", "is prohibited"]);
        let sante_b = tsd_json(&servi_b, "/api/system/health");
        let store = tsd_composant(&sante_b, "store");
        assert_eq!(store["fts_levels_detail"], json!(format!("structure de `{fts}` non lue ({TSD_MOTEUR})")), "B : les niveaux, phrase fixe : {store}");
        assert_eq!(store["fts_levels_cause"], json!("source_illisible"), "B : la classe est gardée : {store}");
        let forwarder = tsd_composant(&sante_b, "forwarder");
        assert!(
            forwarder["detail"].as_str().unwrap_or_default().starts_with(&format!(
                "1 destination(s) configurée(s), mais le nombre de destinations EN ERREUR est NON LU ({TSD_MOTEUR}) : "
            )),
            "B : l'état des destinations, phrase fixe : {forwarder}"
        );
        println!("{TSD_FIN}");
    }

    // ---------------------------------------------------------------- la mesure du processus et l'identité de l'hôte

    const TSD_PROCESSUS_ENFANT: &str = "TSD_ENFANT_PROCESSUS_ET_HOTE";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant dont la racine `/proc` et le fichier d'identité de l'hôte sont
    /// remplacés (`PLUME_TEMOIN_RACINE_PROC`, `PLUME_TEMOIN_FICHIER_HOTE`, chemins qui portent le marqueur) : phase
    /// `panne` (fichiers absents, deux tours de lecture), `retour` (fichiers fabriqués, une lecture), `rechute` (retirés,
    /// deux tours). (1) Rien de ce qui est servi au lecteur et à l'administrateur de A ne porte le marqueur. (2)
    /// `process.detail` et `host.identity_detail` valent leurs phrases fixes, classe gardée. (3) Au journal, UNE ligne
    /// par mesure et par panne, avec le chemin et le texte du système : aucune au retour, une de nouveau à la rechute.
    #[tokio::test]
    async fn tsd_processus_et_hote_ni_chemin_ni_texte_du_systeme_servis() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSD_PROCESSUS_ENFANT).is_err() {
            let tmp = crate::tmp_possede::TmpPossede::neuf("tsd-processus");
            let racine = tmp.sous(&format!("{TSD_MARQUEUR}-proc")).as_str().to_string();
            let hote = tmp.sous(&format!("{TSD_MARQUEUR}-hostname")).as_str().to_string();
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tsd_arguments("tsd_processus_et_hote_ni_chemin_ni_texte_du_systeme_servis"))
                .env(TSD_PROCESSUS_ENFANT, "1")
                .env("PLUME_TEMOIN_RACINE_PROC", &racine)
                .env("PLUME_TEMOIN_FICHIER_HOTE", &hote)
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tsd_issue_de_l_enfant(sortie);
            let attendu = vec![
                format!("{TSD_DETAIL}mesure processeur et mémoire du processus : {racine}/self/stat : No such file or directory (os error 2)"),
            ];
            let processus = format!("{TSD_DETAIL}mesure processeur et mémoire du processus : ");
            assert_eq!(tsd_lignes(&stderr, "panne", &processus), attendu, "processus : UNE ligne pour toutes les lectures\n{stderr}");
            assert!(tsd_lignes(&stderr, "retour", &processus).is_empty(), "processus revenu : aucune ligne\n{stderr}");
            assert_eq!(tsd_lignes(&stderr, "rechute", &processus), attendu, "processus : la rechute est dite de nouveau, une fois\n{stderr}");
            let identite = format!("{TSD_DETAIL}identité de l'hôte : ");
            let attendu = vec![format!(
                "{TSD_DETAIL}identité de l'hôte : {hote} : No such file or directory (os error 2) ; et aucune variable \
                 d'environnement de repli renseignée"
            )];
            assert_eq!(tsd_lignes(&stderr, "panne", &identite), attendu, "identité : UNE ligne pour toutes les lectures\n{stderr}");
            assert!(tsd_lignes(&stderr, "retour", &identite).is_empty(), "identité revenue : aucune ligne\n{stderr}");
            assert_eq!(tsd_lignes(&stderr, "rechute", &identite), attendu, "identité : la rechute est dite de nouveau, une fois\n{stderr}");
            return;
        }
        let racine = std::path::PathBuf::from(std::env::var_os("PLUME_TEMOIN_RACINE_PROC").expect("instrument : racine posée"));
        let hote = std::path::PathBuf::from(std::env::var_os("PLUME_TEMOIN_FICHIER_HOTE").expect("instrument : fichier posé"));
        let (st, _dir, _spool) = tsd_mode1_a_et_b().await;
        let (lecteur_a, admin_a, ..) = tsd_identites();
        eprintln!("{TSD_PHASE}panne");
        let mut servis = tsd_servis(&st, &lecteur_a, &admin_a).await;
        servis.extend(tsd_servis(&st, &lecteur_a, &admin_a).await);
        eprintln!("{TSD_PHASE}retour");
        std::fs::create_dir_all(racine.join("self")).expect("fixture : racine fabriquée");
        std::fs::write(racine.join("self").join("stat"), "1 (tsd) S 0 0 0 0 0 0 0 0 0 0 5 7 0 0\n").expect("fixture : stat");
        std::fs::write(racine.join("self").join("statm"), "100 50 0 0 0 0 0\n").expect("fixture : statm");
        std::fs::write(&hote, "tsd-hote\n").expect("fixture : identité");
        let revenu = tsd_json(&tsd_servis(&st, &lecteur_a, &admin_a).await, "/api/system/metrics");
        assert_eq!(revenu["process"]["verdict"], json!("lu"), "instrument : la mesure revenue se lit : {revenu}");
        assert_eq!(revenu["host"]["identity_verdict"], json!("lu"), "instrument : l'identité revenue se lit : {revenu}");
        std::fs::remove_dir_all(&racine).expect("fixture : racine retirée");
        std::fs::remove_file(&hote).expect("fixture : identité retirée");
        eprintln!("{TSD_PHASE}rechute");
        servis.extend(tsd_servis(&st, &lecteur_a, &admin_a).await);
        servis.extend(tsd_servis(&st, &lecteur_a, &admin_a).await);
        eprintln!("{TSD_PHASE}fin");
        tsd_rien_ne_fuit(&servis, &[TSD_MARQUEUR]);
        let json = tsd_json(&servis, "/api/system/metrics");
        assert_eq!(json["process"]["detail"], json!(format!("mesure processeur et mémoire du processus non lue ({TSD_SYSTEME})")), "{json}");
        assert_eq!(json["process"]["cause"], json!("source_absente"), "la classe est gardée : {json}");
        assert_eq!(json["host"]["identity_detail"], json!(format!("identité de l'hôte non lue ({TSD_SYSTEME})")), "{json}");
        assert_eq!(json["host"]["identity_cause"], json!("source_absente"), "la classe est gardée : {json}");
        println!("{TSD_FIN}");
    }

    // ---------------------------------------------------------------- les ventilations de processus

    const TSD_CAUSES_ENFANT: &str = "TSD_ENFANT_DERNIERES_CAUSES";
    const TSD_GENRE_EVENEMENT: &str = "tsd.evenement_d_acces";
    const TSD_TRACE: &str = "tsd.trace_operateur";
    const TSD_GENRE_ENVOI: &str = "tsd_genre_de_canal";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant, dans un tour du tenant B : un événement d'accès non écrit, une
    /// trace d'accès opérateur non écrite et un envoi d'alerte non pris, comptés avec une cause qui porte le marqueur ; une
    /// expiration d'engagement refusée par un déclencheur qui lève le marqueur (geste de fond compté par son balayage) ;
    /// une ventilation de la base tentée sur un chemin absent qui porte le marqueur. (1) Rien de ce qui est servi au
    /// lecteur et à l'administrateur de A, ni au lecteur de B, ne porte le marqueur ; rien de ce qui est servi à A ne porte
    /// le nom de B. (2) Les trois ventilations servent la phrase fixe comme dernière cause, compte 1 ; le geste sert son
    /// étape et la phrase qui renvoie au journal ; le composant `detection` nomme le genre et la phrase fixe ; la
    /// ventilation de la base sert sa cause et la phrase fixe. (3) Le journal porte, pour chacun, sa ligne avec le marqueur.
    #[tokio::test]
    async fn tsd_dernieres_causes_des_ventilations_de_processus_ni_texte_du_moteur_ni_chemin_servis() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSD_CAUSES_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tsd_arguments("tsd_dernieres_causes_des_ventilations_de_processus_ni_texte_du_moteur_ni_chemin_servis"))
                .env(TSD_CAUSES_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tsd_issue_de_l_enfant(sortie);
            let une = |prefixe: &str| -> String {
                let l = tsd_lignes(&stderr, "comptes", prefixe);
                assert_eq!(l.len(), 1, "UNE ligne « {prefixe} » : {l:?}\n{stderr}");
                assert!(l[0].contains(TSD_MARQUEUR), "la ligne porte le texte : {l:?}");
                l[0].clone()
            };
            une(&format!("[plume] événement d'accès '{TSD_GENRE_EVENEMENT}' NON écrit"));
            une(&format!("[plume] accès opérateur cross-tenant SANS sa trace '{TSD_TRACE}'"));
            une(&format!("[plume] dispatch (tenant '{TSD_B}') : alerte 1 : envoi NON PRIS par le canal 2 (genre {TSD_GENRE_ENVOI})"));
            une("[engagement] WARN expiration de l'engagement 'tsd-eng'");
            une("[ventilation] NON MESURÉE (connexion_lecture) : aucune connexion de lecture disponible sur ");
            return;
        }
        let (st, _dir, _spool) = tsd_mode1_a_et_b().await;
        let (lecteur_a, admin_a, lecteur_b, admin_b) = tsd_identites();
        let tmp = crate::tmp_possede::TmpPossede::neuf("tsd-ventilation");
        let absente = tmp.sous(&format!("{TSD_MARQUEUR}-ventilation")).as_str().to_string();
        let handle_b = crate::state::req_db(&st, &lecteur_b);
        {
            let c = handle_b.lock();
            let t = now();
            c.execute(
                "INSERT INTO engagement(id,name,box,scope,window_start,window_end,status,created) \
                 VALUES('tsd-eng','tsd-eng','greybox','[\"192.0.2.0/24\"]',?1,?2,'active',?1)",
                params![t - 7200, t - 10],
            )
            .expect("fixture : engagement échu");
            c.execute_batch(&format!(
                "CREATE TRIGGER tsd_refus BEFORE UPDATE ON engagement BEGIN SELECT RAISE(ABORT, '{TSD_MARQUEUR} engagement'); END;"
            ))
            .expect("fixture : écriture refusée par un déclencheur");
        }
        eprintln!("{TSD_PHASE}comptes");
        {
            let _tour = crate::metrics::nommer_le_tenant_du_tour(TSD_B);
            crate::metrics::compter_un_evenement_d_acces_non_ecrit(TSD_GENRE_EVENEMENT, &format!("no such table: main.{TSD_MARQUEUR}"));
            crate::metrics::compter_un_acces_operateur_non_trace(TSD_TRACE, &format!("no such table: main.{TSD_MARQUEUR}"));
            crate::metrics::compter_un_envoi_d_alerte_refuse(1, 2, TSD_GENRE_ENVOI, &format!("no such table: main.{TSD_MARQUEUR}"));
            assert_eq!(crate::handlers::engagement::expire_due_engagements_conn(&handle_b.lock(), now()), 0, "instrument : l'expiration est refusée");
            let _ = crate::ventilation_serie::tour(&handle_b, &absente);
        }
        eprintln!("{TSD_PHASE}fin");
        let mut servi_a = tsd_servis(&st, &lecteur_a, &admin_a).await;
        servi_a.extend(tsd_servis(&st, &lecteur_a, &admin_a).await);
        let servi_b = tsd_servis(&st, &lecteur_b, &admin_b).await;
        tsd_rien_ne_fuit(&servi_a, &[TSD_MARQUEUR, TSD_B]);
        tsd_rien_ne_fuit(&servi_b, &[TSD_MARQUEUR]);
        let json = tsd_json(&servi_a, "/api/system/metrics");
        let servie = json!({ "n": 1, "derniere_cause": TSD_CAUSE_SERVIE });
        assert_eq!(json["ingest"]["evenements_d_acces_non_ecrits"][TSD_GENRE_EVENEMENT], servie, "événements d'accès : {json}");
        assert_eq!(json["ingest"]["acces_operateur_non_traces"][TSD_TRACE], servie, "traces d'accès opérateur : {json}");
        assert_eq!(json["scheduler"]["envois_d_alerte_refuses"][TSD_GENRE_ENVOI], servie, "envois d'alerte : {json}");
        assert_eq!(
            json["scheduler"]["gestes_de_fond_non_valides"]["engagement : expiration"]["derniere_cause"],
            json!(format!("écriture refusée ({TSD_MOTEUR})")),
            "geste de fond : l'étape et la phrase qui renvoie au journal : {json}"
        );
        assert_eq!(json["db"]["ventilation"]["detail"], json!("ventilation de la base non mesurée (détail au seul journal du démon)"), "{json}");
        assert_eq!(json["db"]["ventilation"]["cause"], json!("connexion_lecture"), "la cause de la ventilation est gardée : {json}");
        let detection = tsd_composant(&tsd_json(&servi_a, "/api/system/health"), "detection");
        assert!(
            detection["detail"].as_str().unwrap_or_default().contains(&format!("{TSD_GENRE_EVENEMENT} : 1 (dernière cause : {TSD_CAUSE_SERVIE})")),
            "le composant `detection` nomme le genre et la phrase fixe : {detection}"
        );
        println!("{TSD_FIN}");
    }

    // ---------------------------------------------------------------- les lectures du catalogue et du nombre de destinations

    const TSD_LECTURES_ENFANT: &str = "TSD_ENFANT_CATALOGUE_ET_NOMBRE_DE_DESTINATIONS";
    const TSD_BASE_CATALOGUE: &str = "tsd-base-catalogue";
    const TSD_BASE_VIDE: &str = "tsd-base-vide";

    /// Un autorisateur qui refuse la lecture du catalogue (`sqlite_master`, sous ses deux noms) ou de toute colonne de
    /// `destination` (le `COUNT(*)` compris, qui lit la table sans colonne).
    fn tsd_refuser(conn: &Connection, table_refusee: &'static str) {
        conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name, .. } if table_name == table_refusee => Authorization::Deny,
            AuthAction::Read { table_name: "sqlite_schema", .. } if table_refusee == "sqlite_master" => Authorization::Deny,
            _ => Authorization::Allow,
        }));
    }

    fn tsd_rendre_la_main(conn: &Connection) {
        conn.authorizer::<fn(AuthContext<'_>) -> Authorization>(None);
    }

    /// CE QU'IL TIENT, dans un enfant, sur deux bases nommées, par les corps de production (`destination_health_de_la_base`,
    /// `niveaux_des_index_de_la_base`) appelés directement :
    ///   * base « catalogue » : la lecture du catalogue est refusée. (1) Le détail servi des destinations et celui des
    ///     niveaux valent leurs phrases fixes, en entier, sans le texte du moteur. (2) Au journal, UNE ligne par site pour
    ///     deux lectures, qui porte la base, ce qui n'a pas été lu et le texte du moteur. (3) La table retirée, lue (aucune
    ///     destination configurée, aucun index) : aucune ligne ; le catalogue refusé de nouveau : la rechute est dite, une
    ///     fois par site ;
    ///   * base « vide » : la lecture du nombre de destinations est refusée ; mêmes jugements, le retour se faisant par une
    ///     table présente et VIDE (aucune destination configurée).
    #[test]
    fn tsd_catalogue_et_nombre_de_destinations_non_lus_dits_une_fois_et_rechute_apres_absente_ou_vide() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSD_LECTURES_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tsd_arguments("tsd_catalogue_et_nombre_de_destinations_non_lus_dits_une_fois_et_rechute_apres_absente_ou_vide"))
                .env(TSD_LECTURES_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tsd_issue_de_l_enfant(sortie);
            // Les lignes d'un site, phase par phase : une à la panne, aucune au retour, une à la rechute ; chacune porte la
            // base et ce qui n'a pas été lu, puis le texte du moteur : un refus de l'autorisateur, « access to <table>.<colonne>
            // is prohibited » pour une colonne lue (celle du catalogue que le moteur juge en premier n'est pas fixée ici),
            // « not authorized » pour le `COUNT(*)`, qui lit la table sans colonne.
            let juger = |sujet: &str, base: &str, quoi: &str, moteur: (&str, &str), panne: &str, retour: &str, rechute: &str| {
                let debut = format!("{TSD_DETAIL}{sujet} de la base {base} : {quoi} : {}", moteur.0);
                let des_sites = |phase: &str| tsd_lignes(&stderr, phase, &format!("{TSD_DETAIL}{sujet} de la base "));
                for phase in [panne, rechute] {
                    let l = des_sites(phase);
                    assert_eq!(l.len(), 1, "{sujet}, {base}, {phase} : UNE ligne pour deux lectures : {l:?}\n{stderr}");
                    assert!(l[0].starts_with(&debut) && l[0].ends_with(moteur.1), "{sujet}, {base}, {phase} : la ligne porte le texte du moteur : {l:?}");
                }
                assert!(des_sites(retour).is_empty(), "{sujet}, {base} : lu au retour, aucune ligne\n{stderr}");
            };
            let (cat, vide) = (TSD_BASE_CATALOGUE, TSD_BASE_VIDE);
            let interdit = ("access to sqlite_", " is prohibited");
            juger("état des destinations", cat, "présence de la table au catalogue", interdit, "catalogue_panne", "catalogue_retour", "catalogue_rechute");
            juger("niveaux de l'index plein-texte", cat, "catalogue des index plein-texte non lu", interdit, "catalogue_panne", "catalogue_retour", "catalogue_rechute");
            juger("état des destinations", vide, "nombre de destinations", ("not authorized", "not authorized"), "vide_panne", "vide_retour", "vide_rechute");
            return;
        }
        use crate::mesure_environnement::Mesure;
        let non_lu = |quoi: &str| {
            (
                "yellow",
                format!(
                    "état des destinations NON LU ({quoi} : {TSD_MOTEUR}) : ce n'est PAS « aucune destination configurée » et ce \
                     n'est PAS « destination(s) OK » — ni le nombre de destinations ni leurs erreurs ne sont établis ici."
                ),
            )
        };
        let catalogue_non_lu = Mesure::Illisible { cause: "source_illisible", detail: format!("catalogue des index plein-texte non lu ({TSD_MOTEUR})") };
        let aucune = ("idle", "aucune destination configurée".to_string());
        let lire = |conn: &Connection, base: &str| {
            (crate::metrics::destination_health_de_la_base(conn, base), crate::compactage_fts::niveaux_des_index_de_la_base(conn, base))
        };

        let cat = Connection::open_in_memory().expect("base en mémoire");
        cat.execute_batch("CREATE TABLE destination(name TEXT, enabled INTEGER, last_error TEXT);").expect("fixture : destination");
        eprintln!("{TSD_PHASE}catalogue_panne");
        tsd_refuser(&cat, "sqlite_master");
        for _ in 0..2 {
            let (d, n) = lire(&cat, TSD_BASE_CATALOGUE);
            assert_eq!(d, non_lu("présence de la table au catalogue"), "catalogue refusé : destinations, phrase fixe");
            assert_eq!(n, catalogue_non_lu, "catalogue refusé : niveaux, phrase fixe");
        }
        eprintln!("{TSD_PHASE}catalogue_retour");
        tsd_rendre_la_main(&cat);
        cat.execute_batch("DROP TABLE destination;").expect("fixture : table retirée");
        assert_eq!(lire(&cat, TSD_BASE_CATALOGUE), (aucune.clone(), Mesure::Lue(vec![])), "instrument : table absente lue");
        eprintln!("{TSD_PHASE}catalogue_rechute");
        tsd_refuser(&cat, "sqlite_master");
        for _ in 0..2 {
            assert_eq!(lire(&cat, TSD_BASE_CATALOGUE).0, non_lu("présence de la table au catalogue"), "rechute : phrase fixe");
        }
        tsd_rendre_la_main(&cat);

        let vide = Connection::open_in_memory().expect("base en mémoire");
        vide.execute_batch("CREATE TABLE destination(name TEXT, enabled INTEGER, last_error TEXT);").expect("fixture : destination");
        eprintln!("{TSD_PHASE}vide_panne");
        tsd_refuser(&vide, "destination");
        for _ in 0..2 {
            assert_eq!(crate::metrics::destination_health_de_la_base(&vide, TSD_BASE_VIDE), non_lu("nombre de destinations"), "nombre refusé : phrase fixe");
        }
        eprintln!("{TSD_PHASE}vide_retour");
        tsd_rendre_la_main(&vide);
        assert_eq!(crate::metrics::destination_health_de_la_base(&vide, TSD_BASE_VIDE), aucune, "instrument : table vide lue");
        eprintln!("{TSD_PHASE}vide_rechute");
        tsd_refuser(&vide, "destination");
        for _ in 0..2 {
            assert_eq!(crate::metrics::destination_health_de_la_base(&vide, TSD_BASE_VIDE), non_lu("nombre de destinations"), "rechute : phrase fixe");
        }
        tsd_rendre_la_main(&vide);
        eprintln!("{TSD_PHASE}fin");
        println!("{TSD_FIN}");
    }

    // ---------------------------------------------------------------- la relecture de « Banni / Pass » après le semis

    const TSD_BANNI_PASS_ENFANT: &str = "TSD_ENFANT_RELECTURE_DU_BANNI_PASS";

    /// CE QU'IL TIENT, dans un enfant : « Banni / Pass » présent, le semis lit sa présence (lecture permise) et ne dit rien ;
    /// la relecture qui suit est refusée (seconde lecture de `dashboard.name`). Le compte sert l'étape et une phrase qui
    /// renvoie au journal (`comptes_de_transaction::compter_un_geste_de_fond_non_valide`) : la ligne `[seed]` de cette
    /// relecture porte le texte du moteur, et c'est la seule ligne `[seed]` du passage.
    #[test]
    fn tsd_banni_pass_relecture_refusee_dite_au_journal_du_semis() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSD_BANNI_PASS_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tsd_arguments("tsd_banni_pass_relecture_refusee_dite_au_journal_du_semis"))
                .env(TSD_BANNI_PASS_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tsd_issue_de_l_enfant(sortie);
            assert_eq!(
                tsd_lignes(&stderr, "relecture", "[seed]"),
                vec![
                    "[seed] le tableau de bord « Banni / Pass » : sa présence n'a pas pu être relue après le semis (access to \
                     dashboard.name is prohibited) — comptée sous « présence non lue », relue au prochain démarrage"
                        .to_string()
                ],
                "la relecture refusée est dite au journal, avec le texte du moteur\n{stderr}"
            );
            return;
        }
        let conn = day2_conn();
        crate::seeds::seed_banpass_dashboard_et_compter_son_refus(&conn);
        let present: i64 = conn.query_row("SELECT COUNT(*) FROM dashboard WHERE name='Banni / Pass'", [], |r| r.get(0)).expect("fixture : lue");
        assert_eq!(present, 1, "instrument : « Banni / Pass » présent avant le passage jugé");
        let lectures = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let vues = lectures.clone();
        conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "dashboard", column_name: "name" } => {
                if vues.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 { Authorization::Allow } else { Authorization::Deny }
            }
            _ => Authorization::Allow,
        }));
        eprintln!("{TSD_PHASE}relecture");
        crate::seeds::seed_banpass_dashboard_et_compter_son_refus(&conn);
        eprintln!("{TSD_PHASE}fin");
        tsd_rendre_la_main(&conn);
        assert_eq!(lectures.load(std::sync::atomic::Ordering::SeqCst), 2, "instrument : la présence lue par le semis, puis la relecture refusée");
        println!("{TSD_FIN}");
    }
}
