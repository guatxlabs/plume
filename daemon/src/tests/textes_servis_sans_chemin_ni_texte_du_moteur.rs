// =====================================================================================
// `P10.31-j` (reste de la vague CU) — LES TEXTES SERVIS HORS DES BILANS DE BOUCLE NE PORTENT NI CHEMIN, NI TEXTE DU
// SYSTÈME, NI TEXTE DU MOTEUR.
//
// Les surfaces jugées sont celles qu'un lecteur authentifié reçoit quel que soit son rôle et, en mode multi-tenant,
// quel que soit son tenant : `/metrics`, `/api/system/metrics`, `/api/system/health`, et le paquet de diagnostic remis à
// l'administrateur d'un tenant. Un marqueur est posé dans le texte de l'erreur (nom d'une table retirée, lu par une vue)
// ou dans le chemin (nom de répertoire) ; chaque témoin cherche ce marqueur dans tout ce qui est servi, puis sur la
// sortie d'erreur d'un processus enfant, où le détail doit se trouver.
//
// CE QU'ILS TIENNENT, un témoin par site, par la surface qui sert :
//   * `tss_liste_…` — la liste des tenants actifs non lue (`state::for_each_active_tenant`, plan de contrôle) : le bilan
//     publié porte la classe de cause et la phrase fixe ; la dernière cause servie de `ticks_aveugles.tenants_actifs` est
//     la phrase fixe ; le journal porte UNE ligne pour deux tours (une par panne, ligne d'avant inchangée) ;
//   * `tss_spool_…` — le spool non énuméré (`ingest::ingest_once`, publié comme le fait la boucle d'ingestion), la
//     profondeur de file et la quarantaine non lues (`metrics::spool_queue_depth`, `metrics::spool_quarantine_depth`,
//     composant `ingest` et `ingest.*_detail`) : phrases fixes servies ; au journal, UNE ligne par cause pour deux passages
//     et plusieurs lectures, et de nouveau une après un passage et une lecture réussis ; le mémo du passage n'est ni
//     celui de la file ni celui de la quarantaine ;
//   * `tss_config_d_…` — un sous-dossier de `config.d` non listé (`overlays_adossement::Chargement::ouvrir`, bilan de la
//     passe `overlays`) : phrase fixe servie sous la classe `source_illisible` ; une ligne de journal par listing
//     illisible, chemin compris ;
//   * `tss_derniere_cause_…` — la dernière cause d'un balayage aveugle (`metrics::cause_servie_d_un_tick_aveugle`), jouée
//     par le dispatch du tenant B dont la table des canaux ne se lit pas, lue par un lecteur de A : la phrase fixe est
//     servie, ni le texte du moteur ni le nom de B ; la ligne de journal du tick (tenant du tour, texte du moteur) est là ;
//   * `tss_pipeline_…` — la santé du pipeline d'ingest non lue (composant `ingest`) : phrase fixe servie, UNE ligne de
//     journal pour plusieurs lectures, nommant la base, et de nouveau une après une lecture réussie ;
//   * `tss_pipeline_par_base_…` — en mode multi-tenant, lectures alternées du tenant cassé et d'un tenant sain : UNE ligne
//     pour toutes, qui nomme la base du tenant cassé (le mémo est par base, pas par processus) ; deux bases cassées lues
//     en alternance : une ligne chacune ; une base remise puis recassée : une ligne de plus, pour elle seule ;
//   * `tss_cause_fermee_…` — une cause de l'ensemble fermé (`transaction_orpheline_sur_l_ecrivain`) est servie telle
//     quelle comme dernière cause d'un balayage aveugle ;
//   * `tss_la_ligne_…` — la ligne d'un détail retiré a la forme de celle d'un tick aveugle (tenant du tour par la règle
//     de forme).
//
// MUTANTS (posés sous `cfg!(test)` par la variable de mutation, retirés avant l'index), chacun vu ROUGE seul à
// l'assertion visée : par site, un qui remet le texte dans ce qui est servi (CV1_A_TEXTE, CV1_B_TEXTE, CV1_Q_TEXTE,
// CV1_QQ_TEXTE, CV1_C_TEXTE, CV1_D_TEXTE, CV1_E_TEXTE) et un qui retire la ligne de journal (CV1_A_JOURNAL,
// CV1_B_JOURNAL, CV1_H_JOURNAL_FILE, CV1_H_JOURNAL_QUAR, CV1_C_JOURNAL, CV1_D_JOURNAL, CV1_E_JOURNAL) ; pour la ligne
// dite une fois par cause, un qui l'écrit à chaque appel (CV1_DJ_CHAQUE) et un qui n'oublie jamais (CV1_DJ_OUBLI,
// CV1_B_OUBLI, CV1_H_OUBLI, CV1_E_OUBLI) ; pour sa forme, un sans le tenant du tour (CV1_DJ_FORME).
//
// Cinq de plus, vus ROUGES de même : la cause fermée servie comme la phrase fixe (CV1_D_FERME), la classe du listing
// config.d remplacée (CV1_C_CAUSE), le mémo de la santé du pipeline partagé par toutes les bases (CV1_E_PAR_BASE), la
// ligne de la santé du pipeline qui ne nomme pas la base (CV1_E_BASE), l'oubli sauté pour le seul sujet de la
// quarantaine (CV1_QQ_OUBLI).
//
// Quatre de plus, vus ROUGES de même : l'oubli de la santé du pipeline sous une clé constante (CV1_E_OUBLI_CLE), son
// écriture sous une clé constante (CV1_E_DIRE_CLE), le mémo du passage sur le spool partagé avec celui de la file
// (CV1_SPOOL_MEMO_FILE) ou avec celui de la quarantaine (CV1_SPOOL_MEMO_QUAR).
//
// CE QU'ILS NE TIENNENT PAS : les boucles infinies (ingestion, planificateurs) ne sont pas jouées, leur corps l'est ; le
// contrôle d'accès des routes (gestionnaires appelés avec l'identité du lecteur). D'autres textes servis restent à
// aligner sur la même règle.
// =====================================================================================
mod textes_servis_sans_chemin_ni_texte_du_moteur {
    use super::*;
    use crate::bilan_de_tick::BOUCLE_DESTINATIONS;
    use crate::mesure_environnement::{Mesure, CAUSE_FORME_INCONNUE, CAUSE_SOURCE_ABSENTE, CAUSE_SOURCE_ILLISIBLE};
    use serde_json::Value;

    /// Le marqueur : nom d'une table retirée (il entre dans le texte du moteur) et fragment d'un nom de répertoire.
    const TSS_MARQUEUR: &str = "tss_marqueur_cv1";
    const TSS_PHASE: &str = "TSS-PHASE ";
    const TSS_FIN: &str = "TSS-ENFANT-AU-BOUT";
    const TSS_A: &str = "tss-tenant-a";
    const TSS_B: &str = "tss-tenant-b";
    /// Les phrases attendues, écrites ici en entier (un témoin qui les relirait dans le code jugerait le code par
    /// lui-même).
    const TSS_DETAIL: &str = "[plume] détail au seul journal : ";
    const TSS_SYSTEME: &str = "chemin et texte du système au seul journal du démon";
    const TSS_MOTEUR: &str = "texte du moteur au seul journal du démon";
    const TSS_CAUSE_SERVIE: &str = "cause au seul journal du démon";
    /// La ligne par laquelle un enfant dit au parent le chemin d'une base (que le parent ne connaît pas).
    const TSS_BASE: &str = "TSS-BASE ";

    async fn tss_corps(r: axum::response::Response) -> String {
        let octets = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("corps lisible");
        String::from_utf8_lossy(&octets).into_owned()
    }

    /// Les arguments qui ré-exécutent ce binaire de test sur le seul témoin `nom`.
    fn tss_arguments(nom: &str) -> Vec<String> {
        ["--exact", "--nocapture", "--test-threads=1"]
            .iter()
            .map(|a| a.to_string())
            .chain(std::iter::once(format!("tests::textes_servis_sans_chemin_ni_texte_du_moteur::{nom}")))
            .collect()
    }

    /// La sortie d'erreur d'un enfant sorti en 0 et allé jusqu'au bout.
    fn tss_issue_de_l_enfant(sortie: std::process::Output) -> String {
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "l'enfant a échoué : {stdout}\n{stderr}");
        // Un filtre qui ne désigne plus aucun test sort aussi en 0 : la marque prouve que l'enfant a joué le corps.
        assert!(stdout.contains(TSS_FIN), "instrument : l'enfant n'a pas joué le témoin jusqu'au bout : {stdout}\n{stderr}");
        stderr
    }

    /// Le chemin de la base `nom` dit par l'enfant (`TSS-BASE nom=chemin`).
    fn tss_base_de_l_enfant(stderr: &str, nom: &str) -> String {
        let prefixe = format!("{TSS_BASE}{nom}=");
        stderr
            .lines()
            .find_map(|l| l.strip_prefix(&prefixe))
            .unwrap_or_else(|| panic!("instrument : base {nom} non dite par l'enfant : {stderr}"))
            .to_string()
    }

    /// Les lignes de la phase `nom` qui commencent par `prefixe`.
    fn tss_lignes(stderr: &str, nom: &str, prefixe: &str) -> Vec<String> {
        let debut = stderr.split_once(&format!("{TSS_PHASE}{nom}\n")).unwrap_or_else(|| panic!("instrument : phase {nom} absente : {stderr}")).1;
        let corps = debut.split_once(TSS_PHASE).map(|(c, _)| c).unwrap_or(debut);
        corps.lines().filter(|l| l.starts_with(prefixe)).map(str::to_string).collect()
    }

    fn tss_au(nom: &str, role: &str, tenant: &str) -> AuthUser {
        AuthUser { name: nom.into(), role: role.into(), tenant: tenant.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None }
    }

    /// Ce que servent `/metrics`, `/api/system/metrics` et `/api/system/health` au lecteur, et le paquet de diagnostic à
    /// l'administrateur : (route, corps), dans cet ordre.
    async fn tss_servis(st: &AppState, lecteur: &AuthUser, admin: &AuthUser) -> Vec<(&'static str, String)> {
        let prom = tss_corps(crate::handlers::system::metrics_endpoint(State(st.clone())).await).await;
        let json = serde_json::to_string(&crate::handlers::system::system_metrics(State(st.clone()), Extension(lecteur.clone())).await.0).expect("JSON servi");
        let sante = serde_json::to_string(&crate::handlers::system::system_health(State(st.clone()), Extension(lecteur.clone())).await.0).expect("JSON servi");
        let diag = tss_corps(crate::handlers::system::system_diag(State(st.clone()), Extension(admin.clone())).await).await;
        vec![("/metrics", prom), ("/api/system/metrics", json), ("/api/system/health", sante), ("/api/system/diag", diag)]
    }

    fn tss_rien_ne_fuit(servis: &[(&str, String)], interdits: &[&str]) {
        for (route, corps) in servis {
            for i in interdits {
                assert!(!corps.contains(i), "{route} sert « {i} » : {corps}");
            }
        }
    }

    fn tss_json(servis: &[(&str, String)], route: &str) -> Value {
        let corps = &servis.iter().find(|(r, _)| *r == route).unwrap_or_else(|| panic!("instrument : {route} servie")).1;
        serde_json::from_str(corps).expect("JSON servi")
    }

    /// `table` remplacée par une vue sur une table retirée : sa lecture échoue, et le texte du moteur nomme le marqueur.
    fn tss_casser(conn: &Connection, table: &str) {
        conn.execute_batch(&format!(
            "ALTER TABLE {table} RENAME TO tss_{table}_garde; CREATE TABLE {TSS_MARQUEUR}(x INTEGER); \
             CREATE VIEW {table} AS SELECT * FROM {TSS_MARQUEUR}; DROP TABLE {TSS_MARQUEUR};"
        ))
        .expect("fixture : table rendue illisible");
    }

    fn tss_remettre(conn: &Connection, table: &str) {
        conn.execute_batch(&format!("DROP VIEW {table}; ALTER TABLE tss_{table}_garde RENAME TO {table};")).expect("fixture : table remise");
    }

    /// Un état multi-tenant à deux tenants, créés par la route du super-administrateur.
    async fn tss_mode1_a_et_b() -> (AppState, crate::tmp_possede::TmpPossede) {
        let (st, dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "tss-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for t in [TSS_A, TSS_B] {
            let r = crate::tenants::tenant_create(
                State(st.clone()),
                crate::secret_des_gestes::presente_de_test(),
                Extension(super_admin.clone()),
                Json(json!({ "id": t, "name": t, "admin": format!("{t}-adm") })),
            )
            .await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }
        (st, dir)
    }

    fn tss_etat_a_un_tenant() -> AppState {
        tenant_test_state("plume-admin", "plume-editor", "admins", None)
    }

    // ---------------------------------------------------------------- (a) la liste des tenants actifs

    const TSS_LISTE_ENFANT: &str = "TSS_ENFANT_LISTE_DES_TENANTS";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant : la liste des tenants actifs du plan de contrôle ne se lit
    /// pas (marqueur dans le texte du moteur), deux tours de boucle par `tour_des_tenants_sous_bilan` (qui publie). (1)
    /// Rien de ce que servent les trois routes au lecteur de A ni le paquet de diagnostic à l'administrateur de A ne porte
    /// le marqueur ni le nom de B. (2) Le bilan publié vaut la phrase fixe à l'octet, cause `forme_inconnue`, et il est
    /// servi. (3) La dernière cause servie de `ticks_aveugles.tenants_actifs` est la phrase fixe, compte 2. (4) Le
    /// journal porte UNE ligne pour les deux tours, avec le texte du moteur.
    #[tokio::test]
    async fn tss_liste_des_tenants_non_lue_ni_le_texte_du_moteur_ni_un_autre_tenant_ne_sont_servis() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSS_LISTE_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tss_arguments("tss_liste_des_tenants_non_lue_ni_le_texte_du_moteur_ni_un_autre_tenant_ne_sont_servis"))
                .env(TSS_LISTE_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tss_issue_de_l_enfant(sortie);
            let lignes = tss_lignes(&stderr, "liste", "[multi-tenant][jobs] liste des tenants actifs NON LUE (");
            assert_eq!(lignes.len(), 1, "UNE ligne de journal pour deux tours sur la même panne : {lignes:?}\n{stderr}");
            assert!(lignes[0].contains(&format!("no such table: main.{TSS_MARQUEUR}")), "la ligne porte le texte du moteur : {lignes:?}");
            return;
        }
        let (st, _dir) = tss_mode1_a_et_b().await;
        let cp = st.tenants.control.as_ref().expect("fixture : plan de contrôle").conn.clone();
        eprintln!("{TSS_PHASE}liste");
        tss_casser(&cp.lock(), "tenant");
        let mut appels = 0;
        let mut mesure = Mesure::Lue(0);
        for _ in 0..2 {
            mesure = crate::server::boucles_de_fond::tour_des_tenants_sous_bilan(&st.tenants, BOUCLE_DESTINATIONS, |_, _, _| {
                appels += 1;
                Mesure::Lue(0)
            });
        }
        tss_remettre(&cp.lock(), "tenant");
        eprintln!("{TSS_PHASE}fin");
        assert_eq!(appels, 0, "instrument : aucun corps appelé sur la liste non lue");
        let servis = tss_servis(&st, &tss_au("tss-lecteur", "viewer", TSS_A), &tss_au("tss-adm-a", "admin", TSS_A)).await;
        tss_rien_ne_fuit(&servis, &[TSS_MARQUEUR, TSS_B]);
        let detail = format!(
            "1 famille(s) aveugle(s) ce tick — liste des tenants actifs NON LUE ({TSS_MOTEUR}) : aucun tenant n'a été parcouru \
             ce tour (tenants_actifs) ; abandons comptés par ailleurs : 0"
        );
        assert_eq!(mesure, Mesure::Illisible { cause: CAUSE_FORME_INCONNUE, detail: detail.clone() }, "le bilan du tour : la classe et la phrase fixe");
        let json = tss_json(&servis, "/api/system/metrics");
        assert_eq!(json["scheduler"]["destinations_abandons_detail"], json!(detail), "contrôle : le bilan est servi : {json}");
        assert_eq!(
            json["scheduler"]["ticks_aveugles"]["tenants_actifs"],
            json!({ "n": 2, "derniere_cause": TSS_CAUSE_SERVIE }),
            "la dernière cause servie est la phrase fixe : {json}"
        );
        println!("{TSS_FIN}");
    }

    // ---------------------------------------------------------------- (b) le spool, la file et la quarantaine

    const TSS_SPOOL_ENFANT: &str = "TSS_ENFANT_SPOOL";

    /// CE QU'IL TIENT, en MODE À UN TENANT, dans un enfant (registre des bilans et mémos du journal propres au processus).
    /// Phase `spool_absent` : le spool configuré n'existe pas (marqueur dans son chemin) ; deux passages de `ingest_once`
    /// publiés comme le fait la boucle d'ingestion, puis deux tours de lecture. Phase `quarantaine` : un spool présent dont
    /// la quarantaine est un fichier. (1) Rien de ce que servent les trois routes au lecteur non administrateur ni le
    /// paquet de diagnostic ne porte le marqueur. (2) Le bilan publié sous `ingest`, `queue_depth_detail` et
    /// `quarantine_depth_detail` valent leurs phrases fixes, causes gardées. (3) Au journal, UNE ligne par cause : le
    /// spool (deux passages), la file (plusieurs lectures), la quarantaine ; chacune avec le chemin. (4) Après un passage
    /// et une lecture réussis, la rechute du spool et de la file est dite de nouveau, une fois ; de même pour la
    /// quarantaine revenue puis cassée de nouveau avec le même détail. (5) Le mémo du passage n'est ni celui de la file
    /// (passage, file, passage, file sur un spool absent : une ligne pour chacun), ni celui de la quarantaine (passage,
    /// quarantaine lue, passage : une seule ligne, celle du spool).
    #[tokio::test]
    async fn tss_spool_illisible_ni_chemin_ni_texte_du_systeme_ne_sont_servis() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSS_SPOOL_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tss_arguments("tss_spool_illisible_ni_chemin_ni_texte_du_systeme_ne_sont_servis"))
                .env(TSS_SPOOL_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tss_issue_de_l_enfant(sortie);
            let spool = tss_lignes(&stderr, "spool_absent", &format!("{TSS_DETAIL}spool "));
            assert_eq!(spool.len(), 1, "spool : UNE ligne pour deux passages : {spool:?}\n{stderr}");
            assert!(spool[0].contains(TSS_MARQUEUR) && spool[0].ends_with("No such file or directory (os error 2)"), "spool : chemin et texte du système : {spool:?}");
            let file = tss_lignes(&stderr, "spool_absent", &format!("{TSS_DETAIL}file d'ingest : "));
            assert_eq!(file.len(), 1, "file d'ingest : UNE ligne pour toutes les lectures : {file:?}\n{stderr}");
            assert!(file[0].contains(TSS_MARQUEUR), "file d'ingest : la ligne porte le chemin : {file:?}");
            let quarantaine = tss_lignes(&stderr, "quarantaine", &format!("{TSS_DETAIL}quarantaine du spool : "));
            assert_eq!(quarantaine.len(), 1, "quarantaine : UNE ligne pour toutes les lectures : {quarantaine:?}\n{stderr}");
            assert!(quarantaine[0].contains(TSS_MARQUEUR), "quarantaine : la ligne porte le chemin : {quarantaine:?}");
            assert!(tss_lignes(&stderr, "quarantaine", &format!("{TSS_DETAIL}file d'ingest : ")).is_empty(), "file lue : aucune ligne");
            assert!(tss_lignes(&stderr, "retour", TSS_DETAIL).is_empty(), "spool revenu : aucune ligne : {stderr}");
            // Après une lecture réussie, la même panne est dite de nouveau, une fois.
            assert_eq!(tss_lignes(&stderr, "rechute", &format!("{TSS_DETAIL}spool ")), spool, "rechute : la ligne du spool, de nouveau");
            assert_eq!(tss_lignes(&stderr, "rechute", &format!("{TSS_DETAIL}file d'ingest : ")), file, "rechute : la ligne de la file, de nouveau");
            assert!(tss_lignes(&stderr, "quarantaine_retour", TSS_DETAIL).is_empty(), "quarantaine revenue : aucune ligne : {stderr}");
            assert_eq!(
                tss_lignes(&stderr, "quarantaine_rechute", &format!("{TSS_DETAIL}quarantaine du spool : ")),
                quarantaine,
                "rechute de la quarantaine : la même ligne, de nouveau, une fois\n{stderr}"
            );
            // Le mémo du passage est le sien : passage, lecture de la file, passage, lecture de la file sur un spool
            // absent rendent UNE ligne pour le spool et UNE pour la file (un mémo partagé alternerait les deux).
            let spool_et_file = tss_lignes(&stderr, "spool_et_file", &format!("{TSS_DETAIL}spool "));
            assert_eq!(spool_et_file.len(), 1, "passage puis file, deux fois : UNE ligne pour le spool : {spool_et_file:?}\n{stderr}");
            assert!(spool_et_file[0].contains(&format!("{TSS_MARQUEUR}-spool-et-file")), "spool : la ligne nomme ce spool : {spool_et_file:?}");
            let file_et_spool = tss_lignes(&stderr, "spool_et_file", &format!("{TSS_DETAIL}file d'ingest : "));
            assert_eq!(file_et_spool.len(), 1, "passage puis file, deux fois : UNE ligne pour la file : {file_et_spool:?}\n{stderr}");
            assert!(file_et_spool[0].contains(&format!("{TSS_MARQUEUR}-spool-et-file")), "file : la ligne nomme ce spool : {file_et_spool:?}");
            assert_eq!(tss_lignes(&stderr, "spool_et_file", TSS_DETAIL).len(), 2, "aucune autre ligne : {stderr}");
            // Ni celui de la quarantaine : sa lecture réussie (spool absent, quarantaine absente = vrai zéro) entre deux
            // passages n'oublie pas la panne du spool.
            let spool_et_quarantaine = tss_lignes(&stderr, "spool_et_quarantaine", TSS_DETAIL);
            assert_eq!(spool_et_quarantaine.len(), 1, "passage, quarantaine lue, passage : UNE ligne, celle du spool : {spool_et_quarantaine:?}\n{stderr}");
            assert!(
                spool_et_quarantaine[0].starts_with(&format!("{TSS_DETAIL}spool ")) && spool_et_quarantaine[0].contains(&format!("{TSS_MARQUEUR}-spool-et-quarantaine")),
                "la ligne est celle du spool : {spool_et_quarantaine:?}"
            );
            return;
        }
        let tmp = crate::tmp_possede::TmpPossede::neuf("tss-spool");
        let absent = tmp.sous(&format!("{TSS_MARQUEUR}-spool-absent")).as_str().to_string();
        let mut st = tss_etat_a_un_tenant();
        st.spool = Arc::new(absent);
        let (lecteur, admin) = (tss_au("tss-lecteur", "viewer", "default"), tss_au("tss-adm", "admin", "default"));
        eprintln!("{TSS_PHASE}spool_absent");
        for _ in 0..2 {
            let mut bilan = crate::bilan_de_tick::BilanDuPlanificateur::default();
            bilan.absorber(crate::ingest::ingest_once(&st.tenants, &st.spool));
            crate::bilan_de_tick::publier(crate::bilan_de_tick::BOUCLE_INGEST, bilan.mesure());
        }
        let mut servis = tss_servis(&st, &lecteur, &admin).await;
        servis.extend(tss_servis(&st, &lecteur, &admin).await);
        // Le spool revient (passage et lecture réussis), puis disparaît de nouveau : la panne suivante est dite à son tour.
        eprintln!("{TSS_PHASE}retour");
        std::fs::create_dir_all(st.spool.as_str()).expect("fixture : spool revenu");
        assert_eq!(crate::ingest::ingest_once(&st.tenants, &st.spool), Mesure::Lue(0), "instrument : le spool revenu s'énumère");
        assert!(crate::metrics::spool_queue_depth(&st.spool).valeur().is_some(), "instrument : la file revenue se lit");
        std::fs::remove_dir(st.spool.as_str()).expect("fixture : spool retiré de nouveau");
        eprintln!("{TSS_PHASE}rechute");
        let _ = crate::ingest::ingest_once(&st.tenants, &st.spool);
        servis.extend(tss_servis(&st, &lecteur, &admin).await);
        eprintln!("{TSS_PHASE}quarantaine");
        let present = tmp.sous(&format!("{TSS_MARQUEUR}-spool-present")).as_str().to_string();
        std::fs::create_dir_all(&present).expect("fixture : spool présent");
        std::fs::write(crate::state::repertoire_de_quarantaine(&present), b"pas un repertoire").expect("fixture : quarantaine illisible");
        st.spool = Arc::new(present);
        let mut servis_q = tss_servis(&st, &lecteur, &admin).await;
        servis_q.extend(tss_servis(&st, &lecteur, &admin).await);
        // La quarantaine revient (lecture réussie), puis se casse de nouveau avec le même détail : la panne suivante est
        // dite à son tour (le mémo de la quarantaine est oublié par la lecture réussie, pas seulement celui de la file).
        let quarantaine = crate::state::repertoire_de_quarantaine(st.spool.as_str());
        eprintln!("{TSS_PHASE}quarantaine_retour");
        std::fs::remove_file(&quarantaine).expect("fixture : fichier de quarantaine retiré");
        std::fs::create_dir_all(&quarantaine).expect("fixture : quarantaine revenue");
        assert!(crate::metrics::spool_quarantine_depth(&st.spool).valeur().is_some(), "instrument : la quarantaine revenue se lit");
        std::fs::remove_dir(&quarantaine).expect("fixture : quarantaine retirée de nouveau");
        std::fs::write(&quarantaine, b"pas un repertoire").expect("fixture : quarantaine illisible de nouveau");
        eprintln!("{TSS_PHASE}quarantaine_rechute");
        servis_q.extend(tss_servis(&st, &lecteur, &admin).await);
        // Un spool absent neuf (son détail diffère de tout ce qui a été dit) : passage, file, passage, file.
        let spool_et_file = tmp.sous(&format!("{TSS_MARQUEUR}-spool-et-file")).as_str().to_string();
        eprintln!("{TSS_PHASE}spool_et_file");
        for _ in 0..2 {
            assert!(matches!(crate::ingest::ingest_once(&st.tenants, &spool_et_file), Mesure::Illisible { .. }), "instrument : spool non énuméré");
            assert!(crate::metrics::spool_queue_depth(&spool_et_file).valeur().is_none(), "instrument : file non lue");
        }
        // Un autre spool absent neuf : passage, quarantaine (lue : absente), passage.
        let spool_et_quarantaine = tmp.sous(&format!("{TSS_MARQUEUR}-spool-et-quarantaine")).as_str().to_string();
        eprintln!("{TSS_PHASE}spool_et_quarantaine");
        assert!(matches!(crate::ingest::ingest_once(&st.tenants, &spool_et_quarantaine), Mesure::Illisible { .. }), "instrument : spool non énuméré");
        assert_eq!(crate::metrics::spool_quarantine_depth(&spool_et_quarantaine), Mesure::Lue(0), "instrument : quarantaine absente lue, vrai zéro");
        assert!(matches!(crate::ingest::ingest_once(&st.tenants, &spool_et_quarantaine), Mesure::Illisible { .. }), "instrument : spool non énuméré");
        eprintln!("{TSS_PHASE}fin");
        tss_rien_ne_fuit(&servis, &[TSS_MARQUEUR]);
        tss_rien_ne_fuit(&servis_q, &[TSS_MARQUEUR]);
        let detail = format!("1 famille(s) aveugle(s) ce tick — spool : répertoire non énuméré ({TSS_SYSTEME}) ; abandons comptés par ailleurs : 0");
        assert_eq!(
            crate::bilan_de_tick::dernier(crate::bilan_de_tick::BOUCLE_INGEST),
            Some(Mesure::Illisible { cause: CAUSE_SOURCE_ABSENTE, detail: detail.clone() }),
            "le bilan publié : la classe et la phrase fixe"
        );
        let json = tss_json(&servis, "/api/system/metrics");
        assert_eq!(json["scheduler"]["ingest_abandons_detail"], json!(detail), "contrôle : le bilan est servi : {json}");
        assert_eq!(json["ingest"]["queue_depth_cause"], json!(CAUSE_SOURCE_ABSENTE), "la cause de la file est gardée : {json}");
        assert_eq!(json["ingest"]["queue_depth_detail"], json!(format!("file d'ingest : répertoire du spool non lu ({TSS_SYSTEME})")), "{json}");
        let json_q = tss_json(&servis_q, "/api/system/metrics");
        assert_eq!(json_q["ingest"]["quarantine_depth_detail"], json!(format!("quarantaine du spool non lue ({TSS_SYSTEME})")), "{json_q}");
        println!("{TSS_FIN}");
    }

    // ---------------------------------------------------------------- (c) config.d

    const TSS_CONFIG_D_ENFANT: &str = "TSS_ENFANT_CONFIG_D";

    /// CE QU'IL TIENT, en MODE À UN TENANT, dans un enfant : une racine `config.d` (marqueur dans son chemin) dont le
    /// sous-dossier `rules` est un fichier ; la passe `config.d` (`load_overlays_dir`) publie son bilan. (1) Rien de ce
    /// que servent les trois routes au lecteur non administrateur ni le paquet de diagnostic ne porte le marqueur. (2) Le
    /// bilan publié porte la phrase fixe, et il est servi. (3) Le journal porte une ligne par listing illisible (`rules`,
    /// `rules/catalog`), chemin compris.
    #[tokio::test]
    async fn tss_config_d_illisible_ni_chemin_ni_texte_du_systeme_ne_sont_servis() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSS_CONFIG_D_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tss_arguments("tss_config_d_illisible_ni_chemin_ni_texte_du_systeme_ne_sont_servis"))
                .env(TSS_CONFIG_D_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tss_issue_de_l_enfant(sortie);
            let lignes = tss_lignes(&stderr, "config_d", &format!("{TSS_DETAIL}config.d : "));
            assert_eq!(lignes.len(), 2, "une ligne par listing illisible : {lignes:?}\n{stderr}");
            for l in &lignes {
                assert!(l.contains(TSS_MARQUEUR) && l.contains("rules") && l.contains("(os error 20)"), "la ligne porte le chemin et le texte du système : {l}");
            }
            return;
        }
        let tmp = crate::tmp_possede::TmpPossede::neuf("tss-config-d");
        let racine = tmp.sous(&format!("{TSS_MARQUEUR}-config.d")).chemin().to_path_buf();
        std::fs::create_dir_all(&racine).expect("fixture : racine config.d");
        std::fs::write(racine.join("rules"), b"pas un dossier").expect("fixture : rules illisible");
        let conn = test_db();
        eprintln!("{TSS_PHASE}config_d");
        let total = crate::load_overlays_dir(&conn, &racine);
        eprintln!("{TSS_PHASE}fin");
        let st = tss_etat_a_un_tenant();
        let servis = tss_servis(&st, &tss_au("tss-lecteur", "viewer", "default"), &tss_au("tss-adm", "admin", "default")).await;
        tss_rien_ne_fuit(&servis, &[TSS_MARQUEUR]);
        let publie = crate::bilan_de_tick::dernier(crate::overlays_adossement::PASSE_OVERLAYS).expect("instrument : bilan publié");
        assert_eq!(publie, total.mesure(), "instrument : le bilan publié est celui de la passe");
        let detail = publie.detail().unwrap_or_else(|| panic!("instrument : listing illisible : {publie:?}")).to_string();
        assert!(detail.contains(&format!("config.d : sous-dossier d'overlays non listé ({TSS_SYSTEME})")), "la phrase fixe : {detail}");
        // `rules` est un fichier : `read_dir` rend « Not a directory », classé `source_illisible`, et c'est cette classe
        // que le bilan publie (le planificateur garde la première cause).
        assert_eq!(publie.cause(), CAUSE_SOURCE_ILLISIBLE, "le bilan publié porte la classe du listing : {publie:?}");
        let json = tss_json(&servis, "/api/system/metrics");
        assert_eq!(json["scheduler"]["overlays_abandons_detail"], json!(detail), "contrôle : le bilan est servi : {json}");
        assert_eq!(json["scheduler"]["overlays_abandons_cause"], json!(CAUSE_SOURCE_ILLISIBLE), "la classe est servie : {json}");
        println!("{TSS_FIN}");
    }

    // ---------------------------------------------------------------- (d) la dernière cause d'un balayage aveugle

    const TSS_CAUSE_ENFANT: &str = "TSS_ENFANT_DERNIERE_CAUSE";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant : dans le tour du tenant B, une alerte à notifier et la table
    /// des canaux illisible (marqueur dans le texte du moteur) ; le dispatch compte un tick aveugle. (1) Rien de ce que
    /// servent les trois routes au lecteur de A ni le paquet de diagnostic à l'administrateur de A ne porte le marqueur ni
    /// le nom de B. (2) `ticks_aveugles.dispatch_notifiers` sert la phrase fixe, compte 1 ; la ventilation interne garde
    /// le texte du site. (3) Le journal porte la ligne du tick aveugle : tenant du tour et texte du moteur.
    #[tokio::test]
    async fn tss_derniere_cause_d_un_balayage_aveugle_de_b_ni_texte_du_moteur_ni_tenant_servis_a_a() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSS_CAUSE_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tss_arguments("tss_derniere_cause_d_un_balayage_aveugle_de_b_ni_texte_du_moteur_ni_tenant_servis_a_a"))
                .env(TSS_CAUSE_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tss_issue_de_l_enfant(sortie);
            assert_eq!(
                tss_lignes(&stderr, "dispatch", "[plume] balayage de fond AVEUGLE (dispatch_notifiers)"),
                vec![format!(
                    "[plume] balayage de fond AVEUGLE (dispatch_notifiers) (tenant '{TSS_B}') : aucun geste de ce balayage ce \
                     tour-ci : no such table: main.{TSS_MARQUEUR}"
                )],
                "UNE ligne : tenant du tour et texte du moteur\n{stderr}"
            );
            return;
        }
        let (st, _dir) = tss_mode1_a_et_b().await;
        eprintln!("{TSS_PHASE}dispatch");
        let mut joue = false;
        let _ = crate::server::boucles_de_fond::tour_des_tenants_sous_bilan(&st.tenants, BOUCLE_DESTINATIONS, |tid, handle, _| {
            if tid == TSS_B {
                {
                    let c = handle.lock();
                    c.execute(
                        "INSERT INTO alert(ts,rule,severity,title,detail,status,mitre,sources) VALUES(?1,'tss.r',3,'A','','new','','')",
                        params![now()],
                    )
                    .expect("fixture : alerte à notifier");
                    tss_casser(&c, "notifier");
                }
                crate::handlers::notifiers::dispatch_notifications(handle);
                tss_remettre(&handle.lock(), "notifier");
                joue = true;
            }
            Mesure::Lue(0)
        });
        eprintln!("{TSS_PHASE}fin");
        assert!(joue, "instrument : le tour de B a été joué");
        let servis = tss_servis(&st, &tss_au("tss-lecteur", "viewer", TSS_A), &tss_au("tss-adm-a", "admin", TSS_A)).await;
        tss_rien_ne_fuit(&servis, &[TSS_MARQUEUR, TSS_B]);
        let json = tss_json(&servis, "/api/system/metrics");
        assert_eq!(
            json["scheduler"]["ticks_aveugles"]["dispatch_notifiers"],
            json!({ "n": 1, "derniere_cause": TSS_CAUSE_SERVIE }),
            "la dernière cause servie est la phrase fixe : {json}"
        );
        let (_, interne) = crate::metrics::tick_aveugle_de("dispatch_notifiers").expect("instrument : balayage compté");
        assert!(interne.contains(TSS_MARQUEUR), "contrôle : la ventilation interne garde le texte du site : {interne}");
        println!("{TSS_FIN}");
    }

    /// CE QU'IL TIENT : la ligne d'un détail retiré d'un texte servi a la forme de celle d'un tick aveugle — le tenant du
    /// tour par la règle de forme du démon quand un tour l'a posé (un identifiant hors forme dit `!invalid`), rien hors
    /// des tours.
    #[test]
    fn tss_la_ligne_du_detail_nomme_le_tenant_du_tour_par_la_regle_de_forme() {
        use crate::bilan_de_tick::ligne_d_un_detail_au_journal;
        assert_eq!(ligne_d_un_detail_au_journal("tss : détail"), format!("{TSS_DETAIL}tss : détail"), "hors des tours : aucun tenant");
        {
            let hors_forme = "b' x\n[plume] faux";
            assert!(!crate::state::tenant_slug_ok(hors_forme), "fixture : identifiant hors de la forme");
            let _tour = crate::metrics::nommer_le_tenant_du_tour(hors_forme);
            assert_eq!(ligne_d_un_detail_au_journal("tss : détail"), "[plume] détail au seul journal (tenant '!invalid') : tss : détail");
        }
        let _tour = crate::metrics::nommer_le_tenant_du_tour(TSS_B);
        assert_eq!(
            ligne_d_un_detail_au_journal("tss : détail"),
            format!("[plume] détail au seul journal (tenant '{TSS_B}') : tss : détail"),
            "un identifiant de la forme est nommé"
        );
    }

    // ---------------------------------------------------------------- la santé du pipeline d'ingest

    const TSS_PIPELINE_ENFANT: &str = "TSS_ENFANT_PIPELINE";

    /// CE QU'IL TIENT, en MODE À UN TENANT, dans un enfant : la dernière donnée reçue ne se lit pas (la table `snapshot`
    /// remplacée, marqueur dans le texte du moteur), le spool présent et vide ; deux tours de lecture. (1) Rien de ce que
    /// servent les trois routes au lecteur non administrateur ni le paquet de diagnostic ne porte le marqueur. (2) Le
    /// détail du composant `ingest` porte la phrase fixe. (3) Le journal porte UNE ligne pour toutes les lectures.
    #[tokio::test]
    async fn tss_pipeline_non_lu_le_composant_ingest_ne_sert_pas_le_texte_du_moteur() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSS_PIPELINE_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tss_arguments("tss_pipeline_non_lu_le_composant_ingest_ne_sert_pas_le_texte_du_moteur"))
                .env(TSS_PIPELINE_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tss_issue_de_l_enfant(sortie);
            let base = tss_base_de_l_enfant(&stderr, "default");
            let attendu = vec![format!("{TSS_DETAIL}santé du pipeline d'ingest de la base {base} : no such table: main.{TSS_MARQUEUR}")];
            assert_eq!(tss_lignes(&stderr, "pipeline", TSS_DETAIL), attendu, "UNE ligne pour toutes les lectures, avec le texte du moteur\n{stderr}");
            assert!(tss_lignes(&stderr, "retour", TSS_DETAIL).is_empty(), "table revenue : aucune ligne : {stderr}");
            assert_eq!(tss_lignes(&stderr, "rechute", TSS_DETAIL), attendu, "après une lecture réussie, la même panne est dite de nouveau, une fois");
            return;
        }
        let tmp = crate::tmp_possede::TmpPossede::neuf("tss-pipeline");
        let mut st = tss_etat_a_un_tenant();
        st.spool = Arc::new(tmp.racine().as_str().to_string());
        tss_casser(&st.db.lock(), "snapshot");
        let (lecteur, admin) = (tss_au("tss-lecteur", "viewer", "default"), tss_au("tss-adm", "admin", "default"));
        eprintln!("{TSS_BASE}default={}", crate::state::req_db_path(&st, &lecteur));
        eprintln!("{TSS_PHASE}pipeline");
        let mut servis = tss_servis(&st, &lecteur, &admin).await;
        servis.extend(tss_servis(&st, &lecteur, &admin).await);
        // La table revient (lecture réussie), puis se casse de nouveau : la panne suivante est dite à son tour.
        eprintln!("{TSS_PHASE}retour");
        tss_remettre(&st.db.lock(), "snapshot");
        let _ = tss_servis(&st, &lecteur, &admin).await;
        tss_casser(&st.db.lock(), "snapshot");
        eprintln!("{TSS_PHASE}rechute");
        servis.extend(tss_servis(&st, &lecteur, &admin).await);
        eprintln!("{TSS_PHASE}fin");
        tss_rien_ne_fuit(&servis, &[TSS_MARQUEUR]);
        let sante = tss_json(&servis, "/api/system/health");
        let ingest = sante["components"].as_array().and_then(|c| c.iter().find(|v| v["component"] == "ingest")).cloned().unwrap_or_default();
        let detail = ingest["detail"].as_str().unwrap_or_default();
        assert!(
            detail.starts_with(&format!("santé du pipeline d'ingest NON LUE ({TSS_MOTEUR}) : ")),
            "le composant `ingest` porte la phrase fixe : {ingest}"
        );
        println!("{TSS_FIN}");
    }

    const TSS_PIPELINE_PAR_BASE_ENFANT: &str = "TSS_ENFANT_PIPELINE_PAR_BASE";

    /// CE QU'IL TIENT, en MODE MULTI-TENANT, dans un enfant : la dernière donnée reçue de B ne se lit pas (marqueur dans
    /// le texte du moteur), celle de A se lit ; trois fois de suite, la santé lue par un lecteur de B puis par un lecteur
    /// de A. (1) Le journal porte UNE ligne de la santé du pipeline pour les six lectures : la lecture saine de A n'oublie
    /// pas la panne de B. (2) Cette ligne nomme la base de B, jamais celle de A. (3) Rien de ce qui est servi au lecteur de
    /// A ne porte le marqueur ni le nom de B ; B reçoit la phrase fixe. (4) B remise et lue, puis A et B cassées, lues en
    /// alternance trois fois : UNE ligne CHACUNE, qui nomme sa base (le mémo écrit sous la clé de la base lue). (5) B
    /// remise et lue, puis recassée, A toujours cassée : UNE ligne de plus, pour B seule (la lecture réussie oublie la
    /// clé de la base lue). Rien de ce qui est servi à l'un ne porte le marqueur ni le nom de l'autre.
    #[tokio::test]
    async fn tss_pipeline_par_base_la_lecture_d_un_tenant_sain_n_oublie_pas_la_panne_d_un_autre() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(TSS_PIPELINE_PAR_BASE_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(tss_arguments("tss_pipeline_par_base_la_lecture_d_un_tenant_sain_n_oublie_pas_la_panne_d_un_autre"))
                .env(TSS_PIPELINE_PAR_BASE_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let stderr = tss_issue_de_l_enfant(sortie);
            let (base_a, base_b) = (tss_base_de_l_enfant(&stderr, TSS_A), tss_base_de_l_enfant(&stderr, TSS_B));
            assert_ne!(base_a, base_b, "instrument : deux bases distinctes");
            let lignes = tss_lignes(&stderr, "alterne", &format!("{TSS_DETAIL}santé du pipeline d'ingest"));
            assert_eq!(
                lignes,
                vec![format!("{TSS_DETAIL}santé du pipeline d'ingest de la base {base_b} : no such table: main.{TSS_MARQUEUR}")],
                "UNE ligne pour six lectures alternées, qui nomme la base de B\n{stderr}"
            );
            let ligne = |base: &str| format!("{TSS_DETAIL}santé du pipeline d'ingest de la base {base} : no such table: main.{TSS_MARQUEUR}");
            assert!(
                tss_lignes(&stderr, "remise_b", &format!("{TSS_DETAIL}santé du pipeline d'ingest")).is_empty(),
                "B remise et lue : aucune ligne\n{stderr}"
            );
            // Deux bases cassées lues en alternance : chacune a son mémo, sous sa propre clé ; B y entre neuve parce que sa
            // lecture réussie de la phase précédente a oublié sa clé.
            assert_eq!(
                tss_lignes(&stderr, "deux_bases", &format!("{TSS_DETAIL}santé du pipeline d'ingest")),
                vec![ligne(base_a.as_str()), ligne(base_b.as_str())],
                "deux bases cassées, six lectures alternées : UNE ligne CHACUNE, pas une par lecteur (le mémo écrit sous la clé \
                 de la base lue), et celle de B présente (la lecture réussie de B, juste avant, a oublié la clé de B)\n{stderr}"
            );
            // B remise (lecture réussie) puis recassée, A toujours cassée : la lecture réussie de B oublie la clé de B.
            assert_eq!(
                tss_lignes(&stderr, "rechute_par_base", &format!("{TSS_DETAIL}santé du pipeline d'ingest")),
                vec![ligne(base_b.as_str())],
                "B remise puis recassée : UNE ligne de plus, pour B seule\n{stderr}"
            );
            return;
        }
        let (mut st, _dir) = tss_mode1_a_et_b().await;
        // Un spool présent et vide : la file se lit, le composant passe à la santé du pipeline.
        let tmp = crate::tmp_possede::TmpPossede::neuf("tss-pipeline-par-base");
        st.spool = Arc::new(tmp.racine().as_str().to_string());
        let (lecteur_a, lecteur_b) = (tss_au("tss-lecteur-a", "viewer", TSS_A), tss_au("tss-lecteur-b", "viewer", TSS_B));
        eprintln!("{TSS_BASE}{TSS_A}={}", crate::state::req_db_path(&st, &lecteur_a));
        eprintln!("{TSS_BASE}{TSS_B}={}", crate::state::req_db_path(&st, &lecteur_b));
        let base_b = crate::state::req_db(&st, &lecteur_b);
        tss_casser(&base_b.lock(), "snapshot");
        let sante = |au: AuthUser| {
            let st = st.clone();
            async move { serde_json::to_string(&crate::handlers::system::system_health(State(st), Extension(au)).await.0).expect("JSON servi") }
        };
        eprintln!("{TSS_PHASE}alterne");
        let (mut servi_a, mut servi_b) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            servi_b.push(("/api/system/health", sante(lecteur_b.clone()).await));
            servi_a.push(("/api/system/health", sante(lecteur_a.clone()).await));
        }
        let base_a = crate::state::req_db(&st, &lecteur_a);
        let (mut servi_a2, mut servi_b2) = (Vec::new(), Vec::new());
        eprintln!("{TSS_PHASE}remise_b");
        tss_remettre(&base_b.lock(), "snapshot");
        servi_b2.push(("/api/system/health", sante(lecteur_b.clone()).await));
        eprintln!("{TSS_PHASE}deux_bases");
        tss_casser(&base_a.lock(), "snapshot");
        tss_casser(&base_b.lock(), "snapshot");
        for _ in 0..3 {
            servi_a2.push(("/api/system/health", sante(lecteur_a.clone()).await));
            servi_b2.push(("/api/system/health", sante(lecteur_b.clone()).await));
        }
        eprintln!("{TSS_PHASE}rechute_par_base");
        tss_remettre(&base_b.lock(), "snapshot");
        servi_b2.push(("/api/system/health", sante(lecteur_b.clone()).await));
        servi_a2.push(("/api/system/health", sante(lecteur_a.clone()).await));
        tss_casser(&base_b.lock(), "snapshot");
        for _ in 0..2 {
            servi_b2.push(("/api/system/health", sante(lecteur_b.clone()).await));
            servi_a2.push(("/api/system/health", sante(lecteur_a.clone()).await));
        }
        eprintln!("{TSS_PHASE}fin");
        tss_remettre(&base_a.lock(), "snapshot");
        tss_remettre(&base_b.lock(), "snapshot");
        tss_rien_ne_fuit(&servi_a, &[TSS_MARQUEUR, TSS_B]);
        tss_rien_ne_fuit(&servi_b, &[TSS_MARQUEUR]);
        tss_rien_ne_fuit(&servi_a2, &[TSS_MARQUEUR, TSS_B]);
        tss_rien_ne_fuit(&servi_b2, &[TSS_MARQUEUR, TSS_A]);
        let ingest = |corps: &str| {
            let v: Value = serde_json::from_str(corps).expect("JSON servi");
            v["components"].as_array().and_then(|c| c.iter().find(|x| x["component"] == "ingest")).map(|x| x["detail"].clone()).unwrap_or_default()
        };
        assert!(
            ingest(&servi_b[2].1).as_str().unwrap_or_default().starts_with(&format!("santé du pipeline d'ingest NON LUE ({TSS_MOTEUR}) : ")),
            "contrôle : B lit la phrase fixe : {}",
            servi_b[2].1
        );
        assert!(
            !ingest(&servi_a[2].1).as_str().unwrap_or_default().contains("NON LUE"),
            "contrôle : la santé de A se lit : {}",
            servi_a[2].1
        );
        println!("{TSS_FIN}");
    }

    /// CE QU'IL TIENT : une cause de l'ensemble fermé est servie TELLE QUELLE comme dernière cause d'un balayage aveugle.
    /// Un tick aveugle par transaction orpheline, compté sous un balayage propre à ce témoin (aucun autre ne l'écrit), est
    /// servi par `/api/system/metrics` avec `transaction_orpheline_sur_l_ecrivain`, pas la phrase fixe ; la fonction
    /// rend chaque clé de l'ensemble fermé à l'identique, et la phrase fixe pour un texte du moteur.
    #[tokio::test]
    async fn tss_cause_fermee_servie_telle_quelle_comme_derniere_cause_d_un_balayage_aveugle() {
        const TSS_BALAYAGE_ORPHELIN: &str = "tss_balayage_orphelin_cv1";
        let bilan = crate::bilan_de_tick::tick_aveugle_par_transaction_orpheline(TSS_BALAYAGE_ORPHELIN, "tss");
        assert_eq!(bilan.cause(), "transaction_orpheline_sur_l_ecrivain", "instrument : le tick est compté sous la cause dédiée");
        let st = tss_etat_a_un_tenant();
        let json = crate::handlers::system::system_metrics(State(st), Extension(tss_au("tss-lecteur", "viewer", "default"))).await.0;
        assert_eq!(
            json["scheduler"]["ticks_aveugles"][TSS_BALAYAGE_ORPHELIN],
            json!({ "n": 1, "derniere_cause": "transaction_orpheline_sur_l_ecrivain" }),
            "la cause de l'ensemble fermé est servie telle quelle : {json}"
        );
        for c in crate::mesure_environnement::CAUSES {
            assert_eq!(crate::metrics::cause_servie_d_un_tick_aveugle(c), c, "clé fermée rendue à l'identique");
        }
        assert_eq!(crate::metrics::cause_servie_d_un_tick_aveugle("no such table: main.x"), TSS_CAUSE_SERVIE, "texte du moteur : la phrase fixe");
    }
}
