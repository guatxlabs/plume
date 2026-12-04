// =====================================================================================
// `P10.31-j` (reste de la vague CT) — LE BILAN PUBLIÉ D'UNE BOUCLE DE FOND NE PORTE NI L'IDENTIFIANT D'UN OBJET NI LE
// TEXTE DU MOTEUR.
//
// Le bilan des boucles de fond est un état du PROCESSUS (`bilan_de_tick::publier`), servi à tout lecteur authentifié
// quel que soit son rôle et, en mode multi-tenant, quel que soit son tenant : `<boucle>_abandons_detail` de
// `/api/system/metrics`, détail des composants de `/api/system/health`, paquet de diagnostic.
//
// MESURÉ SUR 7bdd35b8, AVANT LE CORRECTIF, par les deux témoins des destinations ci-dessous (rouges) : le lot
// d'événements d'une destination du tenant B ne se lit pas (table `event` remplacée par une vue sur une table retirée,
// dont le nom sert de marqueur dans le texte du moteur) ; le bilan publié sous `destinations` valait « destination <n> :
// liste des éléments dus illisible (<texte du moteur, marqueur compris>) », et ce texte était servi au lecteur du tenant
// A par `/api/system/metrics` et `/api/system/health`, et à son administrateur par le paquet de diagnostic ; en mode à
// un tenant, au lecteur non administrateur de même. Aucune ligne de journal ne portait ce détail.
//
// CE QU'ILS TIENNENT : le bilan publié porte la boucle, la classe de cause (ensemble fermé) et les comptes ; ni le
// numéro de ligne de la destination, ni le texte du moteur, dans aucun mode. Le détail (destination, texte du moteur,
// tenant du tour par la règle de forme) part au journal du démon, une ligne par tick aveugle, lue sur la sortie d'erreur
// d'un processus enfant. La surface réservée à l'administrateur du tenant qui portait déjà ce détail, `last_error` de
// `GET /api/destinations`, est inchangée : elle sert toujours le texte du moteur, à l'administrateur seul.
// Les autres sites qui versaient le texte du moteur dans un bilan publié suivent la même règle, chacun par son témoin
// (`bpm_familles_…`) : `bilan_de_tick::tick_aveugle` (liste des dus illisible ; joué par les connecteurs et les rapports,
// le même constructeur sert les règles, règles avancées, règles de risque, corrélations, lignes de base, playbooks,
// incidents de risque et destinations), la reconstruction refusée du rollup de risque, l'aveu de l'évaluation des
// incidents de risque (levée refusée, clé indécodable, et les deux au même tick : UNE ligne de journal qui porte les
// deux textes du moteur), le mode des playbooks non lu, et le battement de cœur (`freshness::check_heartbeats`, absorbé
// par le tick de détection de chaque tenant : fraîcheur du pipeline non lue, dernière collecte d'un capteur non lue,
// inventaire `host_rollup` de la flotte muette non lu).
//
// MUTANTS (posés sous `cfg!(test)` par la variable de mutation, retirés avant le commit), chacun vu ROUGE à l'assertion
// visée : CU1_D_SANS_CORRECTIF (le site des destinations d'avant), CU1_D_ID (le numéro de ligne remis dans la phrase
// publiée), CU1_D_MOTEUR (le texte du moteur remis), CU1_D_JOURNAL (le bilan construit sans la ligne de journal) ; les
// mêmes trois formes sur `tick_aveugle` (CU1_T_MOTEUR, CU1_T_JOURNAL), sur la reconstruction du rollup (CU1_R1_MOTEUR,
// CU1_R1_JOURNAL), sur l'aveu des incidents (CU1_R2_MOTEUR_REFUS, CU1_R2_MOTEUR_CLE, CU1_R2_JOURNAL, et
// CU1_R2_JOURNAL_PREMIER : la ligne ne garde que le premier aveu quand les deux arrivent au même tick) et sur le mode
// des playbooks (CU1_P_MOTEUR, CU1_P_JOURNAL) ; sur le battement de cœur : CU1_H_PIPE (le texte du moteur remis au nom
// du pipeline), CU1_H_CAPTEUR (remis au nom d'un capteur), CU1_H_MOTEUR (remis à chaque capteur publié), CU1_H_JOURNAL
// (capteurs non lus sans ligne de journal), CU1_F_SANS_CORRECTIF (la flotte muette d'avant), CU1_F_JOURNAL (flotte
// muette sans ligne) ; sur la ligne : CU1_L_MUET (aucune ligne), CU1_L_TENANT (sans le tenant du tour), CU1_L_FORME (le
// tenant du tour sans la règle de forme).
//
// CE QU'ILS NE TIENNENT PAS : la boucle infinie de `spawn_destination_tick` n'est pas jouée (le témoin compose le tour
// des tenants avec le corps de production, `run_due_destinations`) ; le contrôle d'accès des routes (gestionnaires
// appelés avec l'identité du lecteur). D'autres textes servis, hors des bilans de boucle de ce lot, restent à aligner
// sur la même règle.
// =====================================================================================
mod bilan_publie_sans_objet_ni_texte_du_moteur {
    use super::*;
    use crate::bilan_de_tick::BOUCLE_DESTINATIONS;
    use crate::mesure_environnement::{Mesure, CAUSE_FORME_INCONNUE};

    /// Le numéro de ligne de la destination du témoin : il ne doit sortir que par le journal et la surface admin.
    const BPM_DESTINATION: i64 = 7_340_913;
    /// Le nom d'une table retirée, lu par la vue `event` : il entre dans le texte du moteur et sert de marqueur.
    const BPM_MARQUEUR: &str = "bpm_marqueur_moteur_cu1";
    /// La phrase publiée pour le lot illisible d'une destination, écrite ici en entier (un témoin qui la relirait dans
    /// le code jugerait le code par lui-même).
    const BPM_PHRASE_DESTINATION: &str =
        "destinations : lot d'événements d'une destination illisible (texte du moteur au seul journal du démon)";
    /// Le début de la ligne de journal du lot illisible, sans la mention du tenant du tour.
    const BPM_JOURNAL: &str = "[plume] tick de fond AVEUGLE";
    /// Marque de phase sur la sortie d'erreur de l'enfant ; `BPM_MOTEUR` y écrit le texte du moteur lu dans `last_error`.
    const BPM_PHASE: &str = "BPM-PHASE ";
    const BPM_MOTEUR: &str = "BPM-MOTEUR ";
    const BPM_A: &str = "bpm-tenant-a";
    const BPM_B: &str = "bpm-tenant-b";
    /// Le préfixe de `last_error` d'un lot illisible (surface admin, inchangée).
    const BPM_LAST_ERROR: &str = "lecture du lot d'événements refusée : ";

    /// Le corps entier d'une réponse, en texte.
    async fn bpm_corps(r: axum::response::Response) -> String {
        let octets = axum::body::to_bytes(r.into_body(), usize::MAX).await.expect("corps lisible");
        String::from_utf8_lossy(&octets).into_owned()
    }

    /// Une destination webhook activée, jamais jouée (donc due), au numéro de ligne du témoin.
    fn bpm_semer_la_destination(db: &Arc<Mutex<Connection>>) {
        db.lock()
            .execute(
                "INSERT INTO destination(id,type,name,enabled,endpoint,config,filter,batch_max,interval_s) \
                 VALUES(?1,'webhook','bpm-dest',1,'https://192.0.2.10/hook','{}','{}',100,60)",
                params![BPM_DESTINATION],
            )
            .expect("fixture : destination semée");
    }

    /// La table `event` remplacée par une vue sur une table retirée : la lecture du lot échoue au `prepare`, et le texte
    /// du moteur nomme la table retirée (le marqueur).
    fn bpm_casser_les_evenements(db: &Arc<Mutex<Connection>>) {
        db.lock()
            .execute_batch(&format!(
                "ALTER TABLE event RENAME TO bpm_event_garde; CREATE TABLE {BPM_MARQUEUR}(x INTEGER); \
                 CREATE VIEW event AS SELECT * FROM {BPM_MARQUEUR}; DROP TABLE {BPM_MARQUEUR};"
            ))
            .expect("fixture : lot d'événements rendu illisible");
    }

    fn bpm_remettre_les_evenements(db: &Arc<Mutex<Connection>>) {
        db.lock().execute_batch("DROP VIEW event; ALTER TABLE bpm_event_garde RENAME TO event;").expect("fixture : événements remis");
    }

    /// Le `last_error` de la destination du témoin.
    fn bpm_last_error(db: &Arc<Mutex<Connection>>) -> String {
        db.lock()
            .query_row("SELECT last_error FROM destination WHERE id=?1", params![BPM_DESTINATION], |r| r.get::<_, Option<String>>(0))
            .expect("fixture : destination relue")
            .unwrap_or_default()
    }

    /// Les arguments qui ré-exécutent ce binaire de test sur le seul témoin `nom`.
    fn bpm_arguments(nom: &str) -> Vec<String> {
        ["--exact", "--nocapture", "--test-threads=1"]
            .iter()
            .map(|a| a.to_string())
            .chain(std::iter::once(format!("tests::bilan_publie_sans_objet_ni_texte_du_moteur::{nom}")))
            .collect()
    }

    /// (stdout, stderr) d'un enfant sorti en 0 et allé jusqu'au bout (`fin` sur sa sortie standard).
    fn bpm_issue_de_l_enfant(sortie: std::process::Output, fin: &str) -> (String, String) {
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "l'enfant a échoué : {stdout}\n{stderr}");
        // Un filtre qui ne désigne plus aucun test sort aussi en 0 : la marque prouve que l'enfant a joué le corps.
        assert!(stdout.contains(fin), "instrument : l'enfant n'a pas joué le témoin jusqu'au bout : {stdout}\n{stderr}");
        (stdout, stderr)
    }

    /// Les lignes de la phase `nom` du journal de l'enfant : (lignes du tick aveugle, texte du moteur noté par l'enfant).
    fn bpm_phase(stderr: &str, nom: &str) -> (Vec<String>, String) {
        let debut = stderr.split_once(&format!("{BPM_PHASE}{nom}\n")).unwrap_or_else(|| panic!("instrument : phase {nom} absente : {stderr}")).1;
        let corps = debut.split_once(BPM_PHASE).map(|(c, _)| c).unwrap_or(debut);
        let lignes = corps.lines().filter(|l| l.starts_with(BPM_JOURNAL)).map(str::to_string).collect();
        let moteur = corps
            .lines()
            .find_map(|l| l.strip_prefix(BPM_MOTEUR))
            .unwrap_or_else(|| panic!("instrument : texte du moteur non noté en phase {nom} : {stderr}"))
            .to_string();
        (lignes, moteur)
    }

    /// Le bilan du tour : celui de `run_due_destinations` (une destination aveugle, aucun abandon) absorbé par celui du
    /// tour des tenants, d'où les deux enveloppes.
    fn bpm_bilan_attendu() -> Mesure<u64> {
        Mesure::Illisible {
            cause: CAUSE_FORME_INCONNUE,
            detail: format!(
                "1 famille(s) aveugle(s) ce tick — 1 famille(s) aveugle(s) ce tick — {BPM_PHRASE_DESTINATION} ; abandons comptés \
                 par ailleurs : 0 ; abandons comptés par ailleurs : 0"
            ),
        }
    }

    /// Ce qui est servi ne porte ni le marqueur du texte du moteur, ni la destination nommée par son numéro, ni (s'il
    /// est donné) l'identifiant de l'autre tenant.
    fn bpm_rien_ne_fuit(servis: &[(&str, &String)], autre_tenant: Option<&str>) {
        let nommee = format!("destination {BPM_DESTINATION}");
        for (route, corps) in servis {
            assert!(!corps.contains(BPM_MARQUEUR), "{route} sert le texte du moteur : {corps}");
            assert!(!corps.contains(&nommee), "{route} nomme la destination par son numéro de ligne : {corps}");
            if let Some(t) = autre_tenant {
                assert!(!corps.contains(t), "{route} nomme l'autre tenant : {corps}");
            }
        }
    }

    const BPM_MULTI_ENFANT: &str = "BPM_ENFANT_DESTINATION_A_DEUX_TENANTS";
    const BPM_MULTI_FIN: &str = "BPM-MULTI-ENFANT-AU-BOUT";

    /// CE QU'IL TIENT, dans un sous-processus seul (le registre des bilans publiés est global au processus), en MODE
    /// MULTI-TENANT : deux tenants créés par la route du super-administrateur ; un tour de la boucle des destinations par
    /// `tour_des_tenants_sous_bilan` (qui pose le tenant du tour et PUBLIE), le corps de chaque tenant étant
    /// `run_due_destinations`, celui du tick de sortie ; chez B, une destination due dont le lot d'événements ne se lit
    /// pas (marqueur dans le texte du moteur). (1) Le bilan rendu et publié sous `destinations` vaut la phrase fixe, à
    /// l'octet, cause `forme_inconnue`. (2) Il est servi (JSON des métriques, santé, paquet de diagnostic), et rien de
    /// ce que servent `/metrics`, `/api/system/metrics` et `/api/system/health` à un LECTEUR de A, ni le paquet de
    /// diagnostic à l'ADMINISTRATEUR de A, ne porte le marqueur, la destination nommée par son numéro, ni l'identifiant
    /// de B. (3) Le journal de l'enfant porte UNE ligne pour ce tick aveugle, après deux lectures : tenant B, destination
    /// par son numéro, texte du moteur entier (celui que `last_error` a reçu, marqueur compris).
    #[tokio::test]
    async fn bpm_destination_aveugle_du_tenant_b_rien_de_son_objet_ni_du_moteur_n_est_servi_a_a() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(BPM_MULTI_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(bpm_arguments("bpm_destination_aveugle_du_tenant_b_rien_de_son_objet_ni_du_moteur_n_est_servi_a_a"))
                .env(BPM_MULTI_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let (_, stderr) = bpm_issue_de_l_enfant(sortie, BPM_MULTI_FIN);
            let (lignes, moteur) = bpm_phase(&stderr, "multi");
            assert!(moteur.contains(BPM_MARQUEUR), "instrument : le texte du moteur porte le marqueur : {moteur}");
            assert_eq!(
                lignes,
                vec![format!("{BPM_JOURNAL} (tenant '{BPM_B}') : destination {BPM_DESTINATION} : lot d'événements illisible : {moteur}")],
                "le journal porte UNE ligne pour le tick aveugle : tenant, destination et texte du moteur"
            );
            return;
        }
        let (st, _dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "bpm-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for t in [BPM_A, BPM_B] {
            let r = crate::tenants::tenant_create(
                State(st.clone()),
                crate::secret_des_gestes::presente_de_test(),
                Extension(super_admin.clone()),
                Json(json!({ "id": t, "name": t, "admin": format!("{t}-adm") })),
            )
            .await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }
        eprintln!("{BPM_PHASE}multi");
        let mut visites: Vec<String> = Vec::new();
        let mut last_error_de_b = String::new();
        let mesure = crate::server::boucles_de_fond::tour_des_tenants_sous_bilan(&st.tenants, BOUCLE_DESTINATIONS, |tid, handle, db_path| {
            visites.push(tid.to_string());
            let b = tid == BPM_B;
            if b {
                bpm_semer_la_destination(handle);
                bpm_casser_les_evenements(handle);
            }
            let bilan = run_due_destinations(handle, db_path);
            if b {
                bpm_remettre_les_evenements(handle);
                last_error_de_b = bpm_last_error(handle);
            }
            bilan
        });
        assert!(visites.iter().any(|t| t == BPM_A) && visites.iter().any(|t| t == BPM_B), "instrument : A et B parcourus : {visites:?}");
        let moteur = last_error_de_b
            .strip_prefix(BPM_LAST_ERROR)
            .unwrap_or_else(|| panic!("instrument : le lot de B est refusé à la lecture : {last_error_de_b}"))
            .to_string();
        eprintln!("{BPM_MOTEUR}{moteur}");
        assert_eq!(crate::bilan_de_tick::dernier(BOUCLE_DESTINATIONS), Some(mesure.clone()), "instrument : le bilan du tour est PUBLIÉ sous `destinations`");

        let lecteur_a = AuthUser { name: "bpm-lecteur".into(), role: "viewer".into(), tenant: BPM_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let admin_a = AuthUser { name: "bpm-adm-a".into(), role: "admin".into(), tenant: BPM_A.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let prom = bpm_corps(crate::handlers::system::metrics_endpoint(State(st.clone())).await).await;
        let json_a = serde_json::to_string(&crate::handlers::system::system_metrics(State(st.clone()), Extension(lecteur_a.clone())).await.0).expect("JSON servi");
        let sante_a = serde_json::to_string(&crate::handlers::system::system_health(State(st.clone()), Extension(lecteur_a)).await.0).expect("JSON servi");
        let diag_a = bpm_corps(crate::handlers::system::system_diag(State(st.clone()), Extension(admin_a)).await).await;
        let detail_publie = mesure.detail().unwrap_or_default().to_string();
        let detail = serde_json::to_string(&detail_publie).expect("détail sérialisable");
        assert!(json_a.contains(&format!("\"destinations_abandons_detail\":{detail}")), "contrôle : /api/system/metrics sert le bilan publié : {json_a}");
        let detail_en_json = detail.trim_matches('"');
        assert!(sante_a.contains(detail_en_json), "contrôle : /api/system/health sert le bilan publié : {sante_a}");
        assert!(diag_a.contains(detail_en_json), "contrôle : le paquet de diagnostic sert le bilan publié : {diag_a}");
        bpm_rien_ne_fuit(
            &[
                ("/metrics", &prom),
                ("/api/system/metrics (lecteur de A)", &json_a),
                ("/api/system/health (lecteur de A)", &sante_a),
                ("/api/system/diag (administrateur de A)", &diag_a),
            ],
            Some(BPM_B),
        );
        assert_eq!(mesure, bpm_bilan_attendu(), "le bilan du tour : la boucle, la classe de cause et les comptes, rien de l'objet ni du moteur");
        eprintln!("{BPM_PHASE}fin");
        println!("{BPM_MULTI_FIN}");
    }

    const BPM_MODE0_ENFANT: &str = "BPM_ENFANT_DESTINATION_A_UN_TENANT";
    const BPM_MODE0_FIN: &str = "BPM-MODE0-ENFANT-AU-BOUT";

    /// CE QU'IL TIENT, dans un sous-processus seul, en MODE À UN TENANT : la même destination aveugle, un tour par
    /// `tour_des_tenants_sous_bilan`. (1) Le bilan publié vaut la phrase fixe, à l'octet. (2) Rien de ce que servent
    /// `/metrics`, `/api/system/metrics` et `/api/system/health` à un LECTEUR non administrateur ne porte le marqueur ni
    /// la destination nommée par son numéro (contrôle : le bilan y est servi). (3) La surface réservée à
    /// l'administrateur, `last_error` de `GET /api/destinations`, sert toujours le texte du moteur à l'administrateur,
    /// et refuse le lecteur. (4) Le journal porte UNE ligne, sans tenant nommé (aucun tenant du tour en mode à un
    /// tenant), avec la destination et le texte du moteur.
    #[tokio::test]
    async fn bpm_destination_aveugle_a_un_tenant_le_lecteur_ne_lit_ni_l_objet_ni_le_moteur() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(BPM_MODE0_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(bpm_arguments("bpm_destination_aveugle_a_un_tenant_le_lecteur_ne_lit_ni_l_objet_ni_le_moteur"))
                .env(BPM_MODE0_ENFANT, "1")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let (_, stderr) = bpm_issue_de_l_enfant(sortie, BPM_MODE0_FIN);
            let (lignes, moteur) = bpm_phase(&stderr, "mode0");
            assert!(moteur.contains(BPM_MARQUEUR), "instrument : le texte du moteur porte le marqueur : {moteur}");
            assert_eq!(
                lignes,
                vec![format!("{BPM_JOURNAL} : destination {BPM_DESTINATION} : lot d'événements illisible : {moteur}")],
                "le journal porte UNE ligne pour le tick aveugle : destination et texte du moteur"
            );
            return;
        }
        let st = tenant_test_state("plume-admin", "plume-editor", "admins", None);
        bpm_semer_la_destination(&st.db);
        eprintln!("{BPM_PHASE}mode0");
        bpm_casser_les_evenements(&st.db);
        let mesure = crate::server::boucles_de_fond::tour_des_tenants_sous_bilan(&st.tenants, BOUCLE_DESTINATIONS, |_tid, handle, db_path| {
            run_due_destinations(handle, db_path)
        });
        bpm_remettre_les_evenements(&st.db);
        let last_error = bpm_last_error(&st.db);
        let moteur = last_error
            .strip_prefix(BPM_LAST_ERROR)
            .unwrap_or_else(|| panic!("instrument : le lot est refusé à la lecture : {last_error}"))
            .to_string();
        eprintln!("{BPM_MOTEUR}{moteur}");
        assert_eq!(crate::bilan_de_tick::dernier(BOUCLE_DESTINATIONS), Some(mesure.clone()), "instrument : le bilan du tour est PUBLIÉ");

        let lecteur = AuthUser { name: "bpm-lecteur".into(), role: "viewer".into(), tenant: "default".into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let admin = AuthUser { name: "bpm-adm".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None };
        let prom = bpm_corps(crate::handlers::system::metrics_endpoint(State(st.clone())).await).await;
        let json = serde_json::to_string(&crate::handlers::system::system_metrics(State(st.clone()), Extension(lecteur.clone())).await.0).expect("JSON servi");
        let sante = serde_json::to_string(&crate::handlers::system::system_health(State(st.clone()), Extension(lecteur.clone())).await.0).expect("JSON servi");
        let detail = serde_json::to_string(mesure.detail().unwrap_or_default()).expect("détail sérialisable");
        assert!(json.contains(&format!("\"destinations_abandons_detail\":{detail}")), "contrôle : /api/system/metrics sert le bilan publié : {json}");
        assert!(sante.contains(detail.trim_matches('"')), "contrôle : /api/system/health sert le bilan publié : {sante}");
        bpm_rien_ne_fuit(
            &[("/metrics", &prom), ("/api/system/metrics (lecteur)", &json), ("/api/system/health (lecteur)", &sante)],
            None,
        );
        assert_eq!(mesure, bpm_bilan_attendu(), "le bilan du tour : rien de l'objet ni du moteur, en mode à un tenant aussi");
        // La surface admin d'avant, inchangée : `last_error` porte le texte du moteur, servi à l'administrateur seul.
        let refuse = crate::handlers::destinations::destinations_list(State(st.clone()), Extension(lecteur)).await;
        assert_eq!(refuse.status().as_u16(), 403, "GET /api/destinations refuse le lecteur");
        let liste = bpm_corps(crate::handlers::destinations::destinations_list(State(st.clone()), Extension(admin)).await).await;
        let attendu = serde_json::to_string(&last_error).expect("sérialisable");
        assert!(liste.contains(&attendu), "GET /api/destinations sert à l'administrateur le `last_error` d'avant, texte du moteur compris : {liste}");
        eprintln!("{BPM_PHASE}fin");
        println!("{BPM_MODE0_FIN}");
    }
    // ---------------------------------------------------------------- les autres familles traitées

    /// Le texte du moteur d'une lecture par la vue `event`, `connector` ou `scheduled_report` posée sur la table retirée
    /// (relevé sur 7bdd35b8 par le témoin des destinations : `last_error` le porte tel quel).
    const BPM_TEXTE_DU_MOTEUR: &str = "no such table: main.bpm_marqueur_moteur_cu1";
    /// Le message des déclencheurs qui refusent une écriture du risque : c'est le texte du moteur de ce refus.
    const BPM_REFUS_DU_DECLENCHEUR: &str = "bpm_marqueur_moteur_cu1 refus";
    const BPM_PHRASE_PLAYBOOKS: &str = "playbooks : mode (plume_mode) NON LU — aucun playbook évalué ni riposte posée ce tick ; ce \
         n'est PAS « observe », les playbooks restent dus (texte du moteur au seul journal du démon)";
    const BPM_FAMILLES_ENFANT: &str = "BPM_ENFANT_FAMILLES";
    const BPM_FAMILLES_FIN: &str = "BPM-FAMILLES-ENFANT-AU-BOUT";

    /// Les lignes du tick aveugle de la phase `nom`.
    fn bpm_lignes(stderr: &str, nom: &str) -> Vec<String> {
        let debut = stderr.split_once(&format!("{BPM_PHASE}{nom}\n")).unwrap_or_else(|| panic!("instrument : phase {nom} absente : {stderr}")).1;
        let corps = debut.split_once(BPM_PHASE).map(|(c, _)| c).unwrap_or(debut);
        corps.lines().filter(|l| l.starts_with(BPM_JOURNAL)).map(str::to_string).collect()
    }

    /// Le texte du moteur noté par l'enfant en phase `nom`.
    fn bpm_moteur(stderr: &str, nom: &str) -> String {
        bpm_phase(stderr, nom).1
    }

    /// Une base migrée en mémoire, sous verrou.
    fn bpm_base() -> Arc<Mutex<Connection>> {
        Arc::new(Mutex::new(test_db()))
    }

    /// `table` remplacée par une vue sur une table retirée : sa liste ne se lit pas, et le texte du moteur nomme la table
    /// retirée.
    fn bpm_casser(db: &Arc<Mutex<Connection>>, table: &str) {
        db.lock()
            .execute_batch(&format!(
                "ALTER TABLE {table} RENAME TO bpm_{table}_garde; CREATE TABLE {BPM_MARQUEUR}(x INTEGER); \
                 CREATE VIEW {table} AS SELECT * FROM {BPM_MARQUEUR}; DROP TABLE {BPM_MARQUEUR};"
            ))
            .expect("fixture : liste rendue illisible");
    }

    /// Trois contributions de risque sur une entité : 120 points, au-delà du seuil de 100 posé par l'enfant.
    fn bpm_semer_le_risque(conn: &Connection) {
        bpm_semer_le_risque_de(conn, "198.51.100.8");
    }

    fn bpm_semer_le_risque_de(conn: &Connection, entite: &str) {
        let n = now();
        for (dt, mitre) in [(10, "T1110"), (8, "T1110"), (5, "T1046")] {
            assert!(
                crate::handlers::rba::risk_event_insert(conn, n - dt, "ip", entite, 40, "rule", Some(1), "test", mitre, 2, "prod", None),
                "fixture : contribution de risque"
            );
        }
    }

    /// `snapshot` remplacée par une vue qui n'expose que `ts` : la fraîcheur du pipeline se lit (`MAX(ts)`), la dernière
    /// collecte de chaque capteur d'instantané ne se lit pas (la sonde filtre sur `kind` et groupe par `host`).
    fn bpm_snapshot_sans_kind() -> Arc<Mutex<Connection>> {
        let db = bpm_base();
        db.lock()
            .execute_batch("ALTER TABLE snapshot RENAME TO bpm_snapshot_garde; CREATE VIEW snapshot AS SELECT ts FROM bpm_snapshot_garde;")
            .expect("fixture : capteurs d'instantané illisibles");
        db
    }

    /// (capteur, texte du moteur) de chaque capteur dont la dernière collecte ne se lit pas sur `db`, dans l'ordre de
    /// `COLLECTORS` : l'instrument du témoin des capteurs non lus.
    fn bpm_capteurs_non_lus(db: &Arc<Mutex<Connection>>) -> Vec<(String, String)> {
        let conn = db.lock();
        crate::sondes::COLLECTORS
            .iter()
            .filter_map(|(id, _, _, sonde, _)| sonde.derniere_collecte(&conn).err().map(|e| (id.to_string(), e.to_string())))
            .collect()
    }

    fn bpm_refuser(conn: &Connection, table: &str) {
        conn.execute_batch(&format!(
            "CREATE TRIGGER bpm_refus_{table} BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, '{BPM_REFUS_DU_DECLENCHEUR}'); END;"
        ))
        .expect("fixture : déclencheur de refus");
    }

    /// CE QU'IL TIENT, dans un sous-processus seul (seuils de risque posés sur l'environnement de l'enfant ; journal lu par le parent),
    /// pour chaque famille traitée hors des destinations : le bilan rendu vaut la phrase publiée, à l'octet, sans le texte
    /// du moteur ; le journal porte UNE ligne pour le tick aveugle, avec le texte du moteur.
    ///   * `tick_aveugle` (liste des dus illisible), par `run_due_connectors` et `run_due_reports` ;
    ///   * `rba::tick_ecriture_du_rollup_refusee`, par `rollup_risk` dont la reconstruction est refusée ;
    ///   * l'aveu de `rba::risk_incidents_eval`, par `rollup_risk` dont la levée d'alerte est refusée, puis dont une clé
    ///     d'entité ne se décode pas, puis les deux au même tick (une ligne, les deux textes du moteur séparés par « ; ») ;
    ///   * le mode des playbooks non lu, par `run_playbooks` ;
    ///   * le battement de cœur, par `freshness::check_heartbeats` : fraîcheur du pipeline non lue, dernière collecte des
    ///     capteurs d'instantané non lue, inventaire de la flotte non lu.
    #[test]
    fn bpm_familles_le_bilan_ne_porte_pas_le_texte_du_moteur_et_le_journal_le_porte() {
        let _env = VERROU_ENV_PROCESSUS.read();
        if std::env::var(BPM_FAMILLES_ENFANT).is_err() {
            let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
                .args(bpm_arguments("bpm_familles_le_bilan_ne_porte_pas_le_texte_du_moteur_et_le_journal_le_porte"))
                .env(BPM_FAMILLES_ENFANT, "1")
                // Les seuils du risque sont posés sur l'enfant seul : aucun environnement du processus n'est muté ici.
                .env("PLUME_RISK_SCORE_THRESHOLD", "100")
                .env("PLUME_RISK_TACTICS_THRESHOLD", "0")
                .env("PLUME_RISK_VELOCITY", "0")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("ré-exécution du binaire de test");
            let (_, stderr) = bpm_issue_de_l_enfant(sortie, BPM_FAMILLES_FIN);
            for famille in ["connecteurs", "rapports"] {
                assert_eq!(
                    bpm_lignes(&stderr, famille),
                    vec![format!("{BPM_JOURNAL} : {famille} : liste des éléments dus illisible : {BPM_TEXTE_DU_MOTEUR}")],
                    "{famille} : UNE ligne, avec le texte du moteur"
                );
            }
            assert_eq!(
                bpm_lignes(&stderr, "risque_rollup"),
                vec![format!(
                    "{BPM_JOURNAL} : incidents de risque (reconstruction du rollup refusée, rollup d'avant conservé) : écriture \
                     refusée, aucune alerte de risque évaluée ce tick ({BPM_REFUS_DU_DECLENCHEUR})"
                )],
                "reconstruction du rollup refusée : UNE ligne, avec le texte du moteur"
            );
            assert_eq!(
                bpm_lignes(&stderr, "risque_alerte"),
                vec![format!(
                    "{BPM_JOURNAL} : incidents de risque : écriture refusée (1 écriture(s) d'alerte de risque refusée(s) ; \
                     première refusée : levée, {BPM_REFUS_DU_DECLENCHEUR})"
                )],
                "levée refusée : UNE ligne, avec le texte du moteur"
            );
            // Le texte du moteur d'une clé indécodable nomme la colonne et le type lus (`InvalidColumnType`).
            let cle = bpm_lignes(&stderr, "risque_cle");
            let tete = format!(
                "{BPM_JOURNAL} : incidents de risque : clé d'entité indécodable dans risk_rollup, résolution des alertes de \
                 risque ouvertes SUSPENDUE ce tick ("
            );
            assert_eq!(cle.len(), 1, "clé indécodable : UNE ligne : {cle:?}");
            let moteur = cle[0].strip_prefix(&tete).and_then(|r| r.strip_suffix(')')).unwrap_or_else(|| panic!("clé indécodable : ligne attendue `{tete}<moteur>)`, lue {cle:?}"));
            assert!(moteur.contains("Blob") && moteur.contains("entity"), "clé indécodable : la ligne porte le texte du moteur : {moteur}");
            let mode = bpm_moteur(&stderr, "playbooks");
            assert_eq!(
                bpm_lignes(&stderr, "playbooks"),
                vec![format!(
                    "{BPM_JOURNAL} : playbooks : mode (plume_mode) NON LU — aucun playbook évalué ni riposte posée ce tick ; ce \
                     n'est PAS « observe », les playbooks restent dus ({mode})"
                )],
                "mode des playbooks non lu : UNE ligne, avec le texte du moteur"
            );
            // Une levée refusée ET une clé indécodable au même tick : UNE ligne, qui porte les DEUX textes du moteur, le
            // refus d'abord, séparés par « ; ».
            let deux = bpm_lignes(&stderr, "risque_alerte_et_cle");
            assert_eq!(deux.len(), 1, "levée refusée et clé indécodable au même tick : UNE ligne : {deux:?}");
            let tete = format!(
                "{BPM_JOURNAL} : incidents de risque : écriture refusée (1 écriture(s) d'alerte de risque refusée(s) ; \
                 première refusée : levée, {BPM_REFUS_DU_DECLENCHEUR}) ; incidents de risque : clé d'entité indécodable dans \
                 risk_rollup, résolution des alertes de risque ouvertes SUSPENDUE ce tick ("
            );
            let moteur = deux[0]
                .strip_prefix(&tete)
                .and_then(|r| r.strip_suffix(')'))
                .unwrap_or_else(|| panic!("levée refusée et clé indécodable : ligne attendue `{tete}<moteur>)`, lue {deux:?}"));
            assert!(moteur.contains("Blob") && moteur.contains("entity"), "la même ligne porte le texte du moteur de la clé : {moteur}");
            // Le battement de cœur : la fraîcheur du pipeline non lue, puis des capteurs non lus, puis la flotte muette.
            assert_eq!(
                bpm_lignes(&stderr, "battement_pipeline"),
                vec![format!(
                    "{BPM_JOURNAL} : capteurs : pipeline : {BPM_TEXTE_DU_MOTEUR} — ni levée ni résolution pour ce qui n'a pas été lu"
                )],
                "pipeline non lu : UNE ligne, avec le texte du moteur"
            );
            let non_lus = bpm_capteurs_non_lus(&bpm_snapshot_sans_kind());
            let au_journal: Vec<String> = non_lus.iter().map(|(id, e)| format!("{id} : {e}")).collect();
            assert_eq!(
                bpm_lignes(&stderr, "battement_capteurs"),
                vec![format!(
                    "{BPM_JOURNAL} : capteurs : {} — ni levée ni résolution pour ce qui n'a pas été lu",
                    au_journal.join(" ; ")
                )],
                "capteurs non lus : UNE ligne, chaque capteur avec son texte du moteur"
            );
            assert_eq!(
                bpm_lignes(&stderr, "battement_flotte"),
                vec![format!(
                    "{BPM_JOURNAL} : flotte muette : `host_rollup` illisible ou une ligne indécodable ({BPM_TEXTE_DU_MOTEUR}) — le \
                     parc n'a pas été observé ce tick"
                )],
                "flotte muette non lue : UNE ligne, avec le texte du moteur"
            );
            return;
        }
        assert_eq!(std::env::var("PLUME_RISK_SCORE_THRESHOLD").as_deref(), Ok("100"), "instrument : seuil du risque posé sur l'enfant");

        // `tick_aveugle`, par deux boucles de fond.
        for (famille, table) in [("connecteurs", "connector"), ("rapports", "scheduled_report")] {
            let db = bpm_base();
            bpm_casser(&db, table);
            let moteur = db.lock().prepare(&format!("SELECT 1 FROM {table}")).map(|_| ()).expect_err("instrument : liste illisible").to_string();
            assert_eq!(moteur, BPM_TEXTE_DU_MOTEUR, "instrument : le texte du moteur porte le marqueur");
            eprintln!("{BPM_PHASE}{famille}");
            let bilan = if famille == "connecteurs" {
                crate::handlers::connectors::run_due_connectors(&db, "")
            } else {
                crate::handlers::scheduled_reports::run_due_reports(&db, "")
            };
            assert_eq!(
                bilan,
                Mesure::Illisible {
                    cause: CAUSE_FORME_INCONNUE,
                    detail: format!("{famille} : liste des éléments dus illisible (texte du moteur au seul journal du démon)")
                },
                "{famille} : la famille et la classe de cause, sans le texte du moteur"
            );
        }

        // La reconstruction du rollup de risque refusée.
        let conn = test_db();
        bpm_semer_le_risque(&conn);
        bpm_refuser(&conn, "risk_rollup");
        eprintln!("{BPM_PHASE}risque_rollup");
        assert_eq!(
            crate::handlers::rba::rollup_risk(&conn),
            Mesure::Illisible {
                cause: crate::mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
                detail: "incidents de risque (reconstruction du rollup refusée, rollup d'avant conservé) : écriture refusée, \
                         aucune alerte de risque évaluée ce tick (texte du moteur au seul journal du démon)"
                    .to_string()
            },
            "reconstruction refusée : sans le texte du moteur"
        );

        // La levée d'une alerte de risque refusée.
        let conn = test_db();
        bpm_semer_le_risque(&conn);
        bpm_refuser(&conn, "alert");
        eprintln!("{BPM_PHASE}risque_alerte");
        assert_eq!(
            crate::handlers::rba::rollup_risk(&conn),
            Mesure::Illisible {
                cause: crate::mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
                detail: "incidents de risque : écriture refusée (1 écriture(s) d'alerte de risque refusée(s) ; première refusée : \
                         levée, texte du moteur au seul journal du démon)"
                    .to_string()
            },
            "levée refusée : sans le texte du moteur"
        );

        // Une clé d'entité indécodable : la résolution est suspendue.
        let conn = test_db();
        bpm_semer_le_risque(&conn);
        assert_eq!(crate::handlers::rba::rollup_risk(&conn), Mesure::Lue(0), "instrument : rollup nominal, une alerte ouverte");
        conn.execute("UPDATE risk_event SET entity=CAST(entity AS BLOB)", []).expect("fixture : clé indécodable");
        eprintln!("{BPM_PHASE}risque_cle");
        let bilan = crate::handlers::rba::rollup_risk(&conn);
        assert_eq!(
            bilan,
            Mesure::Illisible {
                cause: CAUSE_FORME_INCONNUE,
                detail: "incidents de risque : clé d'entité indécodable dans risk_rollup, résolution des alertes de risque \
                         ouvertes SUSPENDUE ce tick (texte du moteur au seul journal du démon)"
                    .to_string()
            },
            "clé indécodable : sans le texte du moteur"
        );

        // Le mode des playbooks non lu.
        let db = bpm_base();
        db.lock().execute_batch("UPDATE meta SET value=x'FF' WHERE key='plume_mode';").expect("fixture : mode en BLOB");
        let mode = db
            .lock()
            .query_row("SELECT value FROM meta WHERE key='plume_mode'", [], |r| r.get::<_, String>(0))
            .expect_err("instrument : mode illisible")
            .to_string();
        eprintln!("{BPM_PHASE}playbooks");
        eprintln!("{BPM_MOTEUR}{mode}");
        crate::ledger::declarer_la_liste_pour_ce_temoin();
        assert_eq!(
            crate::handlers::playbooks::run_playbooks(&db, ""),
            Mesure::Illisible { cause: CAUSE_FORME_INCONNUE, detail: BPM_PHRASE_PLAYBOOKS.to_string() },
            "mode des playbooks non lu : sans le texte du moteur"
        );

        // Une levée refusée ET une clé indécodable au même tick : le bilan publié porte les deux phrases, sans aucun des
        // deux textes du moteur.
        let conn = test_db();
        bpm_semer_le_risque(&conn);
        assert_eq!(crate::handlers::rba::rollup_risk(&conn), Mesure::Lue(0), "instrument : rollup nominal, une alerte ouverte");
        conn.execute("UPDATE risk_event SET entity=CAST(entity AS BLOB)", []).expect("fixture : clé indécodable");
        bpm_semer_le_risque_de(&conn, "203.0.113.20");
        bpm_refuser(&conn, "alert");
        eprintln!("{BPM_PHASE}risque_alerte_et_cle");
        assert_eq!(
            crate::handlers::rba::rollup_risk(&conn),
            Mesure::Illisible {
                cause: crate::mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
                detail: "incidents de risque : écriture refusée (1 écriture(s) d'alerte de risque refusée(s) ; première refusée : \
                         levée, texte du moteur au seul journal du démon) ; incidents de risque : clé d'entité indécodable dans \
                         risk_rollup, résolution des alertes de risque ouvertes SUSPENDUE ce tick (texte du moteur au seul journal \
                         du démon)"
                    .to_string()
            },
            "levée refusée et clé indécodable : les deux phrases, sans texte du moteur"
        );

        // Le battement de cœur (`freshness::check_heartbeats`, absorbé par le tick de détection de chaque tenant) : la
        // fraîcheur du pipeline non lue.
        let db = bpm_base();
        bpm_casser(&db, "snapshot");
        eprintln!("{BPM_PHASE}battement_pipeline");
        assert_eq!(
            crate::handlers::freshness::check_heartbeats(&db),
            Mesure::Illisible {
                cause: CAUSE_FORME_INCONNUE,
                detail: "1 famille(s) aveugle(s) ce tick — capteurs : pipeline : non lu — ni levée ni résolution pour ce qui n'a \
                         pas été lu (texte du moteur au seul journal du démon) ; abandons comptés par ailleurs : 0"
                    .to_string()
            },
            "pipeline non lu : le capteur nommé, sans le texte du moteur"
        );

        // Des capteurs d'instantané non lus, la fraîcheur du pipeline lue.
        let db = bpm_snapshot_sans_kind();
        let non_lus = bpm_capteurs_non_lus(&db);
        assert!(non_lus.iter().any(|(id, _)| id == "firewall"), "instrument : la dernière collecte du pare-feu ne se lit pas : {non_lus:?}");
        let publies: Vec<String> = non_lus.iter().map(|(id, _)| format!("{id} : non lu")).collect();
        eprintln!("{BPM_PHASE}battement_capteurs");
        assert_eq!(
            crate::handlers::freshness::check_heartbeats(&db),
            Mesure::Illisible {
                cause: crate::mesure_environnement::CAUSE_SOURCE_ILLISIBLE,
                detail: format!(
                    "1 famille(s) aveugle(s) ce tick — capteurs : {} — ni levée ni résolution pour ce qui n'a pas été lu (texte \
                     du moteur au seul journal du démon) ; abandons comptés par ailleurs : 0",
                    publies.join(" ; ")
                )
            },
            "capteurs non lus : les capteurs nommés, sans le texte du moteur"
        );

        // L'inventaire de la flotte non lu.
        let db = bpm_base();
        bpm_casser(&db, "host_rollup");
        eprintln!("{BPM_PHASE}battement_flotte");
        assert_eq!(
            crate::handlers::freshness::check_heartbeats(&db),
            Mesure::Illisible {
                cause: CAUSE_FORME_INCONNUE,
                detail: "1 famille(s) aveugle(s) ce tick — flotte muette : `host_rollup` illisible ou une ligne indécodable (texte \
                         du moteur au seul journal du démon) — le parc n'a pas été observé ce tick ; abandons comptés par ailleurs : 0"
                    .to_string()
            },
            "flotte muette non lue : sans le texte du moteur"
        );
        eprintln!("{BPM_PHASE}fin");
        println!("{BPM_FAMILLES_FIN}");
    }

    /// CE QU'IL TIENT : la ligne de journal d'un tick aveugle causé par le moteur nomme le tenant du tour par la règle de
    /// forme du démon — un identifiant de la forme tel quel, un identifiant hors forme (apostrophe, saut de ligne, faux
    /// début de ligne) dit `!invalid` ; hors des tours (mode à un tenant), aucun tenant nommé.
    #[test]
    fn bpm_la_ligne_nomme_le_tenant_du_tour_par_la_regle_de_forme() {
        use crate::bilan_de_tick::ligne_d_un_aveu_du_moteur;
        assert_eq!(ligne_d_un_aveu_du_moteur("bpm : détail"), "[plume] tick de fond AVEUGLE : bpm : détail", "hors des tours : aucun tenant");
        {
            let hors_forme = "b' x\n[plume] faux";
            assert!(!crate::state::tenant_slug_ok(hors_forme), "fixture : identifiant hors de la forme");
            let _tour = crate::metrics::nommer_le_tenant_du_tour(hors_forme);
            assert_eq!(ligne_d_un_aveu_du_moteur("bpm : détail"), "[plume] tick de fond AVEUGLE (tenant '!invalid') : bpm : détail");
        }
        let _tour = crate::metrics::nommer_le_tenant_du_tour(BPM_B);
        assert_eq!(
            ligne_d_un_aveu_du_moteur("bpm : détail"),
            format!("[plume] tick de fond AVEUGLE (tenant '{BPM_B}') : bpm : détail"),
            "contrôle : un identifiant de la forme est nommé"
        );
    }
}
