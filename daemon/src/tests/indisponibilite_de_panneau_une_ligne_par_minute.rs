// =====================================================================================
// `P10.32-o` (vague CV) — LA LIGNE D'INDISPONIBILITÉ D'UN PANNEAU (503 d'une écriture du cache refusée, qui porte
// l'identifiant de corrélation servi) : UNE LIGNE ENTIÈRE PAR MINUTE, PAR PANNEAU ET PAR CLASSE, LES AUTRES COMPTÉES.
//
// MESURÉ SUR LA BASE 2cb5ee17 : sous un refus d'écriture qui dure, N interrogations du même panneau dans la même minute
// écrivaient N lignes. Rendu par le mutant SANS_CORRECTIF ci-dessous (une ligne à chaque interrogation) : en (6), sept
// interrogations alternées dans la même minute écrivent sept lignes, où la décision en écrit deux ; en (4), les huit
// premières interrogations en écrivent huit, où la décision en écrit trois. Lignes attendues au total : neuf en (4),
// quatre en (6).
// LA CLASSE EST DANS LA CLÉ du registre (base, panneau, classe) : le refus est noté par plage, deux écrans du même
// panneau sur deux plages servent deux classes en alternance, et une clé par panneau seul faisait de chaque appel un
// changement de classe, donc une ligne entière par interrogation. La classe vient d'un ensemble FERMÉ
// (`ClasseDIndisponibilite`) : résultat non écrit, ou échec non écrit selon la phrase FIXE servie ; toute phrase du
// produit (texte libre) forme une seule classe. LE CHAMP DU COMPTE NOMME SA CLASSE par une étiquette fixe ASCII
// (`ClasseDIndisponibilite::etiquette`) et dit ce qu'il compte : « indisponibilités de la classe <étiquette> tues depuis
// sa ligne précédente pour ce panneau : N », N étant les appels de CETTE classe tus depuis sa ligne précédente (la ligne
// d'une autre classe écrite entre-temps ne les remet pas à zéro et ne les porte pas).
//
// CE QUE CES TÉMOINS JUGENT :
//  (1) la décision, horloge INJECTÉE, sur un registre du type de production : première ligne écrite, les suivantes de la
//      fenêtre tues et comptées, la ligne de la fenêtre suivante porte le compte, la limite de la fenêtre, la première
//      d'une autre classe sort tout de suite SANS le compte de la première (qui reste sur sa classe), deux classes qui
//      alternent ont chacune leur compte, une horloge qui recule ne tait pas, deux tenants ;
//  (2) la borne du registre : plein, une clé neuve retire la plus ancienne, la taille ne dépasse jamais la borne ;
//  (3) l'oubli à la destruction d'un tenant, toutes classes : ni fenêtre ni compte hérités, les autres bases gardent les
//      leurs ;
//  (4) en sous-processus, MODE 1, DEUX tenants réels, par le HANDLER RÉEL `panel_data` : trois interrogations par tenant
//      sous le même refus -> une ligne entière par tenant (la première, à l'octet de la ligne d'avant), trois réponses
//      servies au même corps et à des identifiants distincts ; à l'horloge réelle, une fenêtre ouverte il y a moins d'une
//      minute tait et compte, une fenêtre ouverte il y a plus d'une minute écrit, et la ligne porte le compte (3) ; la
//      première indisponibilité d'une autre classe (échec non écrit, phrase du produit) sort tout de suite, SANS compte :
//      le compte en attente du résultat (1) reste sur sa classe et sort sur la ligne suivante du résultat ; une AUTRE
//      phrase du produit est la même classe (tue) ; la phrase fixe du refus du moteur est une autre classe (écrite) ; la
//      fenêtre suivante de l'autre tenant porte son propre compte (2) ; un SECOND panneau de la même base, interrogé dans
//      la fenêtre ouverte du premier et sous la même classe, écrit sa propre première ligne puis porte son propre compte
//      (1) à sa fenêtre suivante ; chaque compte écrit nomme la classe du résultat ;
//  (5) deux panneaux d'une même base sur le registre de production : chacun sa fenêtre et son compte ;
//  (6) par la route, deux plages d'un même panneau, l'une sous un résultat non écrit, l'autre sous un échec non écrit,
//      interrogées en ALTERNANCE sept fois dans la même minute : deux lignes entières (une par classe), les cinq autres
//      comptées ; à la fenêtre suivante, chaque classe porte SON compte sur SA ligne, nommée (échec 2, résultat 3) ;
//  (7) par la route, résultat et échec du produit sur deux plages : la ligne du résultat qui suit celle de l'échec porte
//      les DEUX appels du résultat tus depuis SA ligne précédente (pas zéro, pas ceux de l'échec) et nomme sa classe ; le
//      compte de chaque ligne est recalculé depuis le journal, classe par classe ;
//  (8) chaque phrase fixe a SA classe, toute autre phrase tombe dans celle du produit, chaque classe a son étiquette
//      écrite en clair ; par la route, les SIX classes de l'ensemble fermé ont chacune leur ligne : un tour écrit six
//      lignes, le deuxième (même minute) est tu, le troisième (fenêtres écoulées) écrit six lignes au compte 1 nommé ;
//  (9) l'oubli à la destruction vaut pour TOUS les panneaux de la base ;
//  (10) registre plein, une clé CONNUE (tue ou écrite) ne retire aucune entrée ;
//  (11) par la route, le compte n'est pas remis à zéro quand le panneau redevient disponible (servi en 200) : la ligne
//      de la rechute porte les deux appels tus d'avant.
// MUTANTS JOUÉS (variable `VERIF_MUT_CV3` lue sous `cfg!(test)`, retirés avant l'indexation), chacun vu ROUGE seul :
// CLASSE_HORS_CLE (la classe retirée de la clé) rougit (3), (4), (6), (7) et la route de (8) ; COMPTE_CROISE (la ligne
// d'une classe porte le compte d'une autre classe du panneau) rougit (3), (4), (6), (7) et la route de (8) ;
// OUBLI_UNE_CLASSE (la destruction n'oublie que la classe du résultat) rougit (3) ; BORNE (éviction retirée) rougit
// (2) ; SANS_CORRECTIF (une ligne à chaque appel) rougit (1) à (11), la table de (8) exceptée. Champ du compte :
// V_CHAMP_SANS_CLASSE (le texte d'avant, sans classe, qui disait « depuis la ligne précédente de ce panneau ») et
// V_CHAMP_AUTRE_CLASSE (l'étiquette d'une autre classe) rougissent (4), (6), (7), (8) et (11). Classes confondues
// (occupée et illisible dans les deux sens, illisible ou tâche rangée dans le produit) ou rangées dans le résultat
// (occupée, illisible, tâche) : sept mutants, chacun rougit (8), la table et la route. V_OUBLI_UN_PANNEAU (la
// destruction n'oublie qu'un panneau) rougit (9) ; V_BORNE_CLE_CONNUE (une clé connue retire la plus ancienne) rougit
// (10) ; V_RAZ_DISPONIBLE (le compte remis à zéro par une écriture réussie) rougit (11).
// CE QUE CES TÉMOINS NE TIENNENT PAS : un compte en attente est perdu à l'arrêt du démon et quand la borne retire
// l'entrée de son panneau et de sa classe (il n'est jamais écrit sur une autre ligne) ; deux phrases du produit
// différentes restent une seule classe ; la ligne de la lecture refusée de la ligne de cache n'est pas concernée.
// =====================================================================================
mod indisponibilite_de_panneau_une_ligne_par_minute {
    use super::*;
    use crate::handlers::panneau_avoue::{
        noter_une_indisponibilite, ClasseDIndisponibilite, CleDIndisponibilite, IndisponibiliteDite, BORNE_DES_INDISPONIBILITES_DITES,
        FENETRE_DES_INDISPONIBILITES_DITES_S,
    };
    use crate::handlers::query::REQUETE_REJETEE_PAR_LE_MOTEUR;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    const CV3_SQL: &str = "SELECT COUNT(*) AS n FROM event";
    const CV3_PHRASE: &str = "cv3 phrase servie de la classe";
    const CV3_PHRASE_AUTRE: &str = "cv3 autre phrase servie";
    const CV3_ENFANT: &str = "CV3_ENFANT_LIGNE_D_INDISPONIBILITE_PAR_MINUTE";
    const CV3_ATTENDU: &str = "CV3-ATTENDU:";
    const CV3_ALPHA: &str = "cv3-alpha";
    const CV3_BETA: &str = "cv3-beta";
    const CV3_RESULTAT: ClasseDIndisponibilite = ClasseDIndisponibilite::ResultatNonEcrit;
    const CV3_ECHEC: ClasseDIndisponibilite = ClasseDIndisponibilite::EchecPhraseDuProduit;
    const CV3_ENFANT_ALTERNANCE: &str = "CV3_ENFANT_DEUX_CLASSES_ALTERNEES";
    const CV3_ENFANT_CLASSE_NOMMEE: &str = "CV3_ENFANT_COMPTE_DE_LA_CLASSE_NOMMEE";
    const CV3_ENFANT_SIX_CLASSES: &str = "CV3_ENFANT_CHAQUE_CLASSE_SA_LIGNE";
    const CV3_ENFANT_RETOUR: &str = "CV3_ENFANT_COMPTE_GARDE_AU_RETOUR_A_LA_DISPONIBILITE";
    const CV3_APPEL: &str = "CV3-APPEL:";
    const CV3_FIN_DE_LIGNE: &str = "aucun calcul armé avant l'expiration du cache";

    /// Le champ du compte attendu, écrit EN CLAIR (pas par la fonction de production) : l'étiquette de la classe et le
    /// nombre d'appels de cette classe tus depuis sa ligne précédente.
    fn cv3_champ(etiquette: &str, n: u64) -> String {
        format!(" ; indisponibilités de la classe {etiquette} tues depuis sa ligne précédente pour ce panneau : {n}")
    }

    /// Relit le journal d'un enfant : pour chaque appel relevé (`CV3-APPEL:<identifiant> <repère>`, dans l'ordre), le
    /// repère et la fin de SA ligne après « l'expiration du cache » (`None` : appel tu, aucune ligne à son identifiant).
    fn cv3_appels_et_fins(stdout: &str, stderr: &str) -> Vec<(String, Option<String>)> {
        let lignes: Vec<&str> = stderr.lines().filter(|l| l.contains("NON ÉCRIT au cache (refus à")).collect();
        stdout
            .lines()
            .filter_map(|l| l.split_once(CV3_APPEL))
            .map(|(_, a)| {
                let (cid, repere) = a.trim().split_once(' ').unwrap_or((a.trim(), ""));
                let fin = lignes
                    .iter()
                    .find(|l| l.starts_with(&format!("[{cid}] ")))
                    .map(|l| l.split_once(CV3_FIN_DE_LIGNE).map(|(_, f)| f.to_string()).unwrap_or_else(|| format!("FORME INATTENDUE : {l}")));
                (repere.to_string(), fin)
            })
            .collect()
    }

    /// Les deux sorties d'un témoin de ce module ré-exécuté en enfant (journal du démon capturé) ; l'enfant sort en 0.
    /// La ré-exécution elle-même s'écrit dans chaque témoin : le protocole à deux bras se lit là où il se joue.
    fn cv3_sorties_de_l_enfant(sortie: &std::process::Output) -> (String, String) {
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
        (stdout, stderr)
    }

    // ---------------------------------------------------------------------------------
    // (1) LA DÉCISION, HORLOGE INJECTÉE.
    // ---------------------------------------------------------------------------------
    #[test]
    fn cv3_decision_fenetre_compte_classe_horloge_et_tenants() {
        let mut r: HashMap<CleDIndisponibilite, IndisponibiliteDite> = HashMap::new();
        let res = |b: &str| (b.to_string(), 1, CV3_RESULTAT);
        let ech = |b: &str| (b.to_string(), 1, CV3_ECHEC);
        let t0 = 1_000_000;
        let f = FENETRE_DES_INDISPONIBILITES_DITES_S;
        assert_eq!(noter_une_indisponibilite(&mut r, res("base-a"), t0), Some(0), "première : écrite, aucun compte");
        for d in [0, 10, f - 1] {
            assert_eq!(noter_une_indisponibilite(&mut r, res("base-a"), t0 + d), None, "dans la fenêtre (+{d}) : tue");
        }
        assert_eq!(noter_une_indisponibilite(&mut r, res("base-a"), t0 + f), Some(3), "fenêtre suivante : écrite avec le compte des trois tues");
        assert_eq!(r[&res("base-a")].tues, 0, "le compte écrit repart de zéro");
        assert_eq!(noter_une_indisponibilite(&mut r, res("base-a"), t0 + f + 1), None, "même classe : tue");
        assert_eq!(
            noter_une_indisponibilite(&mut r, ech("base-a"), t0 + f + 2),
            Some(0),
            "première d'une autre classe : écrite tout de suite, sans le compte de la première classe"
        );
        assert_eq!(r[&res("base-a")].tues, 1, "le compte en attente du résultat reste sur sa classe");
        // Deux classes qui ALTERNENT dans leurs fenêtres : toutes tues, chacune comptée sur sa clé.
        for d in [3, 4, 5, 6, 7] {
            let cle = if d % 2 == 0 { res("base-a") } else { ech("base-a") };
            assert_eq!(noter_une_indisponibilite(&mut r, cle, t0 + f + d), None, "alternance (+{d}) : tue");
        }
        assert_eq!((r[&res("base-a")].tues, r[&ech("base-a")].tues), (3, 3), "alternance : chaque classe compte les siennes");
        assert_eq!(noter_une_indisponibilite(&mut r, ech("base-a"), t0 + f + 8), None, "échec : tu (son quatrième)");
        assert_eq!(noter_une_indisponibilite(&mut r, res("base-a"), t0 + 2 * f), Some(3), "fenêtre suivante du résultat : son compte seul");
        assert_eq!(noter_une_indisponibilite(&mut r, ech("base-a"), t0 + 2 * f + 2), Some(4), "fenêtre suivante de l'échec : son compte seul");
        assert_eq!(noter_une_indisponibilite(&mut r, ech("base-a"), t0 + 2 * f + 3), None, "classe revue : tue");
        assert_eq!(
            noter_une_indisponibilite(&mut r, ech("base-a"), t0 + 5),
            Some(1),
            "horloge qui recule sous la dernière ligne : écrite, elle ne tait pas jusqu'à être rattrapée"
        );
        assert_eq!(noter_une_indisponibilite(&mut r, ech("base-b"), t0 + 6), Some(0), "autre base, même panneau : sa propre fenêtre");
        assert_eq!(noter_une_indisponibilite(&mut r, ech("base-b"), t0 + 7), None, "autre base : tue dans sa fenêtre");
        assert_eq!(r[&ech("base-a")].tues, 0, "le compte de la première base ne prend pas les tues de l'autre");
        // La décision de l'exploitant est UNE ligne par MINUTE : la fenêtre vaut soixante secondes, écrites en clair (pas la
        // constante comparée à elle-même), jugées par la décision elle-même sur une clé neuve.
        let m = ("base-minute".to_string(), 1, CV3_RESULTAT);
        assert_eq!(noter_une_indisponibilite(&mut r, m.clone(), 2_000_000), Some(0), "minute : première ligne");
        assert_eq!(noter_une_indisponibilite(&mut r, m.clone(), 2_000_000 + 59), None, "minute : 59 s après, tue");
        assert_eq!(noter_une_indisponibilite(&mut r, m, 2_000_000 + 60), Some(1), "minute : 60 s après, écrite avec le compte");
        assert_eq!(FENETRE_DES_INDISPONIBILITES_DITES_S, 60, "la fenêtre est d'une minute, soixante secondes");
    }

    // ---------------------------------------------------------------------------------
    // (2) LA BORNE DU REGISTRE.
    // ---------------------------------------------------------------------------------
    #[test]
    fn cv3_borne_du_registre_retire_la_plus_ancienne() {
        let mut r: HashMap<CleDIndisponibilite, IndisponibiliteDite> = HashMap::new();
        for i in 0..BORNE_DES_INDISPONIBILITES_DITES as i64 {
            assert_eq!(noter_une_indisponibilite(&mut r, ("b".to_string(), i, CV3_RESULTAT), 10_000 + i), Some(0), "fixture : panneau {i}");
        }
        assert_eq!(r.len(), BORNE_DES_INDISPONIBILITES_DITES, "contrôle : registre plein");
        // Une classe neuve d'un panneau déjà suivi est une clé neuve : elle passe aussi par la borne.
        let neuve = ("b".to_string(), 1, CV3_ECHEC);
        assert_eq!(noter_une_indisponibilite(&mut r, neuve.clone(), 50_000), Some(0), "clé neuve, registre plein : écrite");
        assert_eq!(r.len(), BORNE_DES_INDISPONIBILITES_DITES, "la taille ne dépasse jamais la borne");
        assert!(r.contains_key(&neuve), "la clé neuve est notée");
        assert!(!r.contains_key(&("b".to_string(), 0, CV3_RESULTAT)), "la plus ancienne est retirée");
        assert!(r.contains_key(&("b".to_string(), 1, CV3_RESULTAT)), "les autres restent");
    }

    // ---------------------------------------------------------------------------------
    // (3) L'OUBLI À LA DESTRUCTION D'UN TENANT.
    // ---------------------------------------------------------------------------------
    #[test]
    fn cv3_base_detruite_oublie_fenetre_et_compte() {
        let detruite = "/cv3-inexistant/detruite.db";
        let autre = "/cv3-inexistant/autre.db";
        let n = now();
        let moteur = ClasseDIndisponibilite::EchecRefusDuMoteur;
        for classe in [CV3_RESULTAT, moteur] {
            assert_eq!(panneau_avoue::dire_une_indisponibilite_de_la_base(detruite, 7, classe, n), Some(0), "fixture : ligne dite ({classe:?})");
            assert_eq!(panneau_avoue::dire_une_indisponibilite_de_la_base(detruite, 7, classe, n + 1), None, "fixture : tue et comptée ({classe:?})");
        }
        assert_eq!(panneau_avoue::dire_une_indisponibilite_de_la_base(autre, 7, CV3_RESULTAT, n), Some(0), "fixture : autre base");
        panneau_avoue::oublier_les_registres_d_une_base_detruite(detruite);
        for classe in [CV3_RESULTAT, moteur] {
            assert_eq!(
                panneau_avoue::dire_une_indisponibilite_de_la_base(detruite, 7, classe, n + 2),
                Some(0),
                "base recréée, classe {classe:?} : sa première ligne sort aussitôt, sans le compte de la base détruite"
            );
        }
        assert_eq!(panneau_avoue::dire_une_indisponibilite_de_la_base(autre, 7, CV3_RESULTAT, n + 2), None, "l'autre base garde sa fenêtre");
        panneau_avoue::oublier_les_registres_d_une_base_detruite(detruite);
        panneau_avoue::oublier_les_registres_d_une_base_detruite(autre);
    }

    // ---------------------------------------------------------------------------------
    // (5) PAR PANNEAU DANS UNE MÊME BASE, SUR LE REGISTRE DE PRODUCTION.
    // ---------------------------------------------------------------------------------
    #[test]
    fn cv3_deux_panneaux_d_une_meme_base_ont_chacun_leur_fenetre() {
        let base = "/cv3-inexistant/deux-panneaux.db";
        let n = now();
        let dire = |id: i64, t: i64| panneau_avoue::dire_une_indisponibilite_de_la_base(base, id, CV3_RESULTAT, t);
        assert_eq!(dire(11, n), Some(0), "panneau 11 : première ligne");
        assert_eq!(dire(12, n + 1), Some(0), "panneau 12, même base, même classe, fenêtre du 11 ouverte : sa propre première ligne");
        assert_eq!(dire(12, n + 2), None, "panneau 12 : tu dans sa fenêtre");
        assert_eq!(dire(12, n + 3), None, "panneau 12 : tu dans sa fenêtre");
        assert_eq!(dire(11, n + 4), None, "panneau 11 : tu dans sa fenêtre");
        let f = FENETRE_DES_INDISPONIBILITES_DITES_S;
        assert_eq!(dire(11, n + f), Some(1), "panneau 11, fenêtre suivante : son compte seul (1), pas celui du 12");
        assert_eq!(dire(12, n + 1 + f), Some(2), "panneau 12, fenêtre suivante : son compte seul (2)");
        panneau_avoue::oublier_les_registres_d_une_base_detruite(base);
    }

    // ---------------------------------------------------------------------------------
    // (4) PAR LA ROUTE, MODE 1, DEUX TENANTS.
    // ---------------------------------------------------------------------------------
    fn cv3_refuser(conn: &Connection) {
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Insert { table_name: "panel_cache" } | AuthAction::Insert { table_name: "panel_cost" } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
    }

    fn cv3_semer(conn: &Connection) -> i64 {
        conn.execute("INSERT INTO dashboard(name,owner,visibility) VALUES('cv3','root','shared')", []).expect("fixture : tableau");
        let did = conn.last_insert_rowid();
        conn.execute("INSERT INTO panel(dashboard_id,title,query,is_soql,viz) VALUES(?1,'cv3',?2,0,'table')", params![did, CV3_SQL])
            .expect("fixture : panneau");
        conn.last_insert_rowid()
    }

    #[tokio::test]
    async fn cv3_route_deux_tenants_une_ligne_par_minute_et_compte() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // panel_data lit load_config()
        if std::env::var(CV3_ENFANT).is_ok() {
            let (st, _dir) = mk_mode1_state();
            for t in [CV3_ALPHA, CV3_BETA] {
                let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(au_super("op-cv3")), Json(json!({ "id": t, "name": t })))
                    .await;
                assert_eq!(r.status().as_u16(), 201, "contrôle : tenant {t} créé");
            }
            let from = now() - 86_400;
            let rk = env_range_key(None, &cache_range_key(from, 0, now()));
            let fp = query_fingerprint(CV3_SQL, false);
            let ligne = |cid: &str, quoi: &str, refusee_a: i64, id: i64, t: &str, compte: &str| {
                format!(
                    "[{cid}] [panel] WARN {quoi} NON ÉCRIT au cache (refus à {refusee_a}), panneau #{id}, tenant \"{t}\" — aucune charge servable en cache : refus nommé servi en 503 (sans `warming`), aucun calcul armé avant l'expiration du cache{compte}"
                )
            };
            let mut attendus: Vec<String> = Vec::new();
            let mut panneaux = Vec::new();
            for t in [CV3_ALPHA, CV3_BETA] {
                let handle = st.tenants.handle_for(t).expect("contrôle : base du tenant");
                let id = cv3_semer(&handle.lock());
                cv3_refuser(&handle.lock());
                let refusee_a = now() - 3;
                assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), id, &rk, &fp, refusee_a, "{}").is_err(), "contrôle {t} : écriture refusée");
                let au = au_tadmin("adm", t);
                let mut cids = Vec::new();
                let mut corps = Vec::new();
                for _ in 0..3 {
                    let (code, mut v) = t3c_json(panel_data(State(st.clone()), Extension(au.clone()), Path(id), t3c_q(from)).await).await;
                    assert_eq!(code, 503, "contrôle {t} : 503 : {v}");
                    cids.push(v["id"].as_str().unwrap_or_default().to_string());
                    v.as_object_mut().map(|o| o.remove("id"));
                    // Les deux instants suivent l'horloge de l'interrogation, pas le refus : retirés avant de comparer.
                    v["stats"]["coverage"].as_object_mut().map(|o| (o.remove("calcule_a"), o.remove("horizon_ts")));
                    corps.push(v);
                }
                assert!(cids.iter().all(|c| !c.is_empty()), "{t} : chaque réponse garde son identifiant : {cids:?}");
                assert!(cids[0] != cids[1] && cids[1] != cids[2] && cids[0] != cids[2], "{t} : identifiants distincts : {cids:?}");
                assert!(corps[0] == corps[1] && corps[1] == corps[2], "{t} : le corps servi ne change pas : {corps:?}");
                attendus.push(ligne(&cids[0], "résultat du dernier calcul", refusee_a, id, t, ""));
                panneaux.push((t, handle, id, refusee_a));
            }
            let ids: Vec<i64> = panneaux.iter().map(|p| p.2).collect();
            assert_eq!(ids[0], ids[1], "contrôle : les deux tenants ont le même numéro de panneau (la fenêtre doit être par base)");
            let (t, handle, id, refusee_a) = &panneaux[0];
            // Un SECOND panneau de la même base, sous le même refus et dans la fenêtre ouverte du premier, de même classe :
            // sa première ligne sort (la fenêtre est par panneau, pas par base), la suivante est tue et comptée pour LUI.
            let id2 = cv3_semer(&handle.lock());
            assert_ne!(id2, *id, "contrôle : second panneau distinct");
            let refusee_a2 = now() - 3;
            assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), id2, &rk, &fp, refusee_a2, "{}").is_err(), "contrôle : écriture refusée (panneau 2)");
            let au = au_tadmin("adm", t);
            let demander2 = || panel_data(State(st.clone()), Extension(au.clone()), Path(id2), t3c_q(from));
            let (code, v) = t3c_json(demander2().await).await;
            assert_eq!(code, 503, "contrôle : 503 du panneau 2 : {v}");
            attendus.push(ligne(v["id"].as_str().unwrap_or_default(), "résultat du dernier calcul", refusee_a2, id2, t, ""));
            let (code, _) = t3c_json(demander2().await).await;
            assert_eq!(code, 503, "contrôle : 503 tu du panneau 2");
            // L'HORLOGE DE LA ROUTE, dans les deux sens, jugée contre l'horloge RÉELLE (une horloge constante, la plage
            // demandée par exemple, ne passe ni l'un ni l'autre) :
            //  - fenêtre ouverte il y a MOINS d'une fenêtre (une minute moins dix secondes) : l'interrogation est TUE et
            //    COMPTÉE, l'instant de la ligne reste celui qu'on a posé ;
            //  - fenêtre ouverte il y a PLUS d'une fenêtre (une minute et une seconde) : la ligne est ÉCRITE avec le compte
            //    des trois tues (pas celui du panneau 2), à un instant compris entre l'instant d'avant et celui d'après.
            let demander = || panel_data(State(st.clone()), Extension(au.clone()), Path(*id), t3c_q(from));
            let ouverte_recemment = now() - 60 + 10;
            assert!(panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), *id, ouverte_recemment), "contrôle : fenêtre notée");
            let (code, v) = t3c_json(demander().await).await;
            assert_eq!(code, 503, "contrôle : 503 dans la fenêtre encore ouverte : {v}");
            let e = panneau_avoue::indisponibilite_dite(&handle.lock(), *id, CV3_RESULTAT).expect("contrôle : entrée du panneau");
            assert_eq!(
                (e.dite_a, e.tues),
                (ouverte_recemment, 3),
                "fenêtre ouverte il y a moins d'une minute à l'horloge réelle : la ligne est tue et comptée, l'instant ne bouge pas"
            );
            assert!(panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), *id, now() - 60 - 1), "contrôle : fenêtre notée");
            let avant = now();
            let (code, v) = t3c_json(demander().await).await;
            let apres = now();
            assert_eq!(code, 503, "contrôle : 503 de la fenêtre suivante : {v}");
            let e = panneau_avoue::indisponibilite_dite(&handle.lock(), *id, CV3_RESULTAT).expect("contrôle : entrée du panneau");
            assert!(
                avant <= e.dite_a && e.dite_a <= apres && e.tues == 0,
                "fenêtre ouverte il y a plus d'une minute : la ligne est écrite à l'horloge réelle [{avant}, {apres}], compte remis à zéro : {e:?}"
            );
            attendus.push(ligne(
                v["id"].as_str().unwrap_or_default(),
                "résultat du dernier calcul",
                *refusee_a,
                *id,
                t,
                &cv3_champ("resultat_non_ecrit", 3),
            ));
            // Une de plus, tue ; puis la classe change (échec non écrit, phrase du produit) : la première de sa classe est
            // écrite tout de suite, SANS compte ; le compte en attente du résultat (1) reste sur la classe du résultat.
            let (code, _) = t3c_json(demander().await).await;
            assert_eq!(code, 503, "contrôle : 503 tu");
            let refusee_b = now() - 2;
            assert!(
                panneau_avoue::cache_ecrire_l_echec_dit(&handle.lock(), *id, &rk, &fp, refusee_b, refusee_b, "{}", CV3_PHRASE).is_err(),
                "contrôle : écriture de l'échec refusée"
            );
            let (code, v) = t3c_json(demander().await).await;
            assert_eq!(code, 503, "contrôle : 503 de l'échec : {v}");
            assert_eq!(v["stats"]["coverage"]["reason"], json!("calcul_echoue"), "contrôle : variante de l'échec : {v}");
            attendus.push(ligne(v["id"].as_str().unwrap_or_default(), "échec du dernier calcul", refusee_b, *id, t, ""));
            // Une AUTRE phrase du produit (texte libre) : même classe, la ligne est tue et comptée ; la phrase est servie.
            let refusee_c = now() - 2;
            assert!(
                panneau_avoue::cache_ecrire_l_echec_dit(&handle.lock(), *id, &rk, &fp, refusee_c, refusee_c, "{}", CV3_PHRASE_AUTRE).is_err(),
                "contrôle : écriture de l'échec à l'autre phrase refusée"
            );
            let (code, v) = t3c_json(demander().await).await;
            assert_eq!(code, 503, "contrôle : 503 de l'échec à l'autre phrase : {v}");
            assert!(v.to_string().contains(CV3_PHRASE_AUTRE), "contrôle : l'autre phrase est servie : {v}");
            // La phrase FIXE du refus du moteur est une autre classe : sa première ligne sort tout de suite, sans compte.
            let refusee_d = now() - 1;
            assert!(
                panneau_avoue::cache_ecrire_l_echec_dit(&handle.lock(), *id, &rk, &fp, refusee_d, refusee_d, "{}", REQUETE_REJETEE_PAR_LE_MOTEUR)
                    .is_err(),
                "contrôle : écriture de l'échec du moteur refusée"
            );
            let (code, v) = t3c_json(demander().await).await;
            assert_eq!(code, 503, "contrôle : 503 de l'échec du moteur : {v}");
            attendus.push(ligne(v["id"].as_str().unwrap_or_default(), "échec du dernier calcul", refusee_d, *id, t, ""));
            // Le résultat revient non écrit, fenêtres écoulées : sa ligne porte SON compte en attente (1), pas celui de
            // l'échec du produit.
            let refusee_e = now() - 1;
            assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), *id, &rk, &fp, refusee_e, "{}").is_err(), "contrôle : résultat refusé à nouveau");
            assert!(
                panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), *id, now() - 2 * FENETRE_DES_INDISPONIBILITES_DITES_S),
                "contrôle : fenêtres notées"
            );
            let (code, v) = t3c_json(demander().await).await;
            assert_eq!(code, 503, "contrôle : 503 du résultat revenu : {v}");
            attendus.push(ligne(
                v["id"].as_str().unwrap_or_default(),
                "résultat du dernier calcul",
                refusee_e,
                *id,
                t,
                &cv3_champ("resultat_non_ecrit", 1),
            ));
            // Fenêtre suivante du panneau 2 : son compte est le sien (une tue), pas celui du premier panneau.
            panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), id2, now() - 2 * FENETRE_DES_INDISPONIBILITES_DITES_S);
            let (code, v) = t3c_json(demander2().await).await;
            assert_eq!(code, 503, "contrôle : 503 du panneau 2, fenêtre suivante : {v}");
            attendus.push(ligne(
                v["id"].as_str().unwrap_or_default(),
                "résultat du dernier calcul",
                refusee_a2,
                id2,
                t,
                &cv3_champ("resultat_non_ecrit", 1),
            ));
            // Fenêtre suivante, tenant beta : son compte est le sien (ses deux tues), pas celui d'alpha.
            let (t_b, handle_b, id_b, refusee_a_b) = &panneaux[1];
            panneau_avoue::antidater_l_indisponibilite_dite(&handle_b.lock(), *id_b, now() - 2 * FENETRE_DES_INDISPONIBILITES_DITES_S);
            let (code, v) = t3c_json(panel_data(State(st.clone()), Extension(au_tadmin("adm", t_b)), Path(*id_b), t3c_q(from)).await).await;
            assert_eq!(code, 503, "contrôle : 503 de beta, fenêtre suivante : {v}");
            attendus.push(ligne(
                v["id"].as_str().unwrap_or_default(),
                "résultat du dernier calcul",
                *refusee_a_b,
                *id_b,
                t_b,
                &cv3_champ("resultat_non_ecrit", 2),
            ));
            for l in &attendus {
                println!("{CV3_ATTENDU}{l}");
            }
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::indisponibilite_de_panneau_une_ligne_par_minute::cv3_route_deux_tenants_une_ligne_par_minute_et_compte",
            ])
            .env(CV3_ENFANT, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
        let mut attendus: Vec<String> = stdout.lines().filter_map(|l| l.split_once(CV3_ATTENDU)).map(|(_, a)| a.to_string()).collect();
        let mut vus: Vec<String> = stderr.lines().filter(|l| l.contains("NON ÉCRIT au cache (refus à")).map(str::to_string).collect();
        attendus.sort();
        vus.sort();
        assert_eq!(attendus.len(), 9, "contrôle : neuf lignes attendues : {stdout}");
        assert_eq!(vus, attendus, "une ligne entière par panneau et par fenêtre, le compte en dernier champ, aucune autre :\n{stderr}");
    }

    // ---------------------------------------------------------------------------------
    // (6) PAR LA ROUTE, DEUX CLASSES QUI ALTERNENT SUR DEUX PLAGES D'UN MÊME PANNEAU.
    // ---------------------------------------------------------------------------------
    #[tokio::test]
    async fn cv3_route_deux_classes_alternees_chacune_sa_ligne_et_son_compte() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // panel_data lit load_config()
        if std::env::var(CV3_ENFANT_ALTERNANCE).is_ok() {
            let (st, _dir) = mk_mode1_state();
            let t = CV3_ALPHA;
            let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(au_super("op-cv3")), Json(json!({ "id": t, "name": t })))
                .await;
            assert_eq!(r.status().as_u16(), 201, "contrôle : tenant créé");
            let handle = st.tenants.handle_for(t).expect("contrôle : base du tenant");
            let id = cv3_semer(&handle.lock());
            cv3_refuser(&handle.lock());
            let from_a = now() - 86_400;
            let from_b = now() - 7 * 86_400;
            let fp = query_fingerprint(CV3_SQL, false);
            let rk_a = env_range_key(None, &cache_range_key(from_a, 0, now()));
            let rk_b = env_range_key(None, &cache_range_key(from_b, 0, now()));
            assert_ne!(rk_a, rk_b, "contrôle : deux plages distinctes");
            let refusee = now() - 3;
            assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), id, &rk_a, &fp, refusee, "{}").is_err(), "contrôle : résultat refusé (A)");
            assert!(
                panneau_avoue::cache_ecrire_l_echec_dit(&handle.lock(), id, &rk_b, &fp, refusee, refusee, "{}", CV3_PHRASE).is_err(),
                "contrôle : échec refusé (B)"
            );
            let au = au_tadmin("adm", t);
            let ligne = |cid: &str, quoi: &str, compte: &str| {
                format!(
                    "[{cid}] [panel] WARN {quoi} NON ÉCRIT au cache (refus à {refusee}), panneau #{id}, tenant \"{t}\" — aucune charge servable en cache : refus nommé servi en 503 (sans `warming`), aucun calcul armé avant l'expiration du cache{compte}"
                )
            };
            let mut attendus: Vec<String> = Vec::new();
            let mut cids = Vec::new();
            // Sept interrogations ALTERNÉES dans la même minute : A, B, A, B, A, B, A.
            for i in 0..7 {
                let (from, quoi) = if i % 2 == 0 { (from_a, "résultat du dernier calcul") } else { (from_b, "échec du dernier calcul") };
                let (code, v) = t3c_json(panel_data(State(st.clone()), Extension(au.clone()), Path(id), t3c_q(from)).await).await;
                assert_eq!(code, 503, "contrôle : 503 n° {i} : {v}");
                let cid = v["id"].as_str().unwrap_or_default().to_string();
                if i < 2 {
                    attendus.push(ligne(&cid, quoi, ""));
                }
                cids.push(cid);
            }
            let distincts: std::collections::HashSet<&String> = cids.iter().collect();
            assert_eq!(distincts.len(), 7, "chaque réponse servie garde son identifiant : {cids:?}");
            // Fenêtre suivante des deux classes : l'échec d'abord (deux tues), puis le résultat (trois tues).
            assert!(
                panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), id, now() - 2 * FENETRE_DES_INDISPONIBILITES_DITES_S),
                "contrôle : fenêtres notées"
            );
            for (from, quoi, etiquette, compte) in
                [(from_b, "échec du dernier calcul", "echec_phrase_du_produit", 2), (from_a, "résultat du dernier calcul", "resultat_non_ecrit", 3)]
            {
                let (code, v) = t3c_json(panel_data(State(st.clone()), Extension(au.clone()), Path(id), t3c_q(from)).await).await;
                assert_eq!(code, 503, "contrôle : 503 de la fenêtre suivante ({quoi}) : {v}");
                attendus.push(ligne(
                    v["id"].as_str().unwrap_or_default(),
                    quoi,
                    &cv3_champ(etiquette, compte),
                ));
            }
            for l in &attendus {
                println!("{CV3_ATTENDU}{l}");
            }
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::indisponibilite_de_panneau_une_ligne_par_minute::cv3_route_deux_classes_alternees_chacune_sa_ligne_et_son_compte",
            ])
            .env(CV3_ENFANT_ALTERNANCE, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let stdout = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&sortie.stderr).into_owned();
        assert_eq!(sortie.status.code(), Some(0), "contrôle : l'enfant sort en 0 : {stdout}\n{stderr}");
        let mut attendus: Vec<String> = stdout.lines().filter_map(|l| l.split_once(CV3_ATTENDU)).map(|(_, a)| a.to_string()).collect();
        let mut vus: Vec<String> = stderr.lines().filter(|l| l.contains("NON ÉCRIT au cache (refus à")).map(str::to_string).collect();
        attendus.sort();
        vus.sort();
        assert_eq!(attendus.len(), 4, "contrôle : quatre lignes attendues : {stdout}");
        assert_eq!(
            vus, attendus,
            "deux classes alternées : une ligne entière par classe, les autres comptées, chaque compte sur la ligne de sa classe :\n{stderr}"
        );
    }

    // ---------------------------------------------------------------------------------
    // (7) PAR LA ROUTE : LE CHAMP DU COMPTE NOMME SA CLASSE ET NE COMPTE QU'ELLE.
    // ---------------------------------------------------------------------------------
    #[tokio::test]
    async fn cv3_route_le_compte_nomme_sa_classe_et_ne_compte_qu_elle() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // panel_data lit load_config()
        if std::env::var(CV3_ENFANT_CLASSE_NOMMEE).is_ok() {
            let (st, _dir) = mk_mode1_state();
            let t = CV3_ALPHA;
            let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(au_super("op-cv3")), Json(json!({ "id": t, "name": t })))
                .await;
            assert_eq!(r.status().as_u16(), 201, "contrôle : tenant créé");
            let handle = st.tenants.handle_for(t).expect("contrôle : base du tenant");
            let id = cv3_semer(&handle.lock());
            cv3_refuser(&handle.lock());
            let from_a = now() - 86_400;
            let from_b = now() - 7 * 86_400;
            let fp = query_fingerprint(CV3_SQL, false);
            let rk_a = env_range_key(None, &cache_range_key(from_a, 0, now()));
            let rk_b = env_range_key(None, &cache_range_key(from_b, 0, now()));
            let refusee = now() - 3;
            assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), id, &rk_a, &fp, refusee, "{}").is_err(), "contrôle : résultat refusé (A)");
            assert!(
                panneau_avoue::cache_ecrire_l_echec_dit(&handle.lock(), id, &rk_b, &fp, refusee, refusee, "{}", CV3_PHRASE).is_err(),
                "contrôle : échec refusé (B)"
            );
            let au = au_tadmin("adm", t);
            // A = résultat non écrit, B = échec non écrit (phrase du produit) ; « | » = fenêtres antidatées.
            // A A A | B A A B | B A
            for pas in ["A", "A", "A", "|", "B", "A", "A", "B", "|", "B", "A"] {
                if pas == "|" {
                    assert!(
                        panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), id, now() - 2 * FENETRE_DES_INDISPONIBILITES_DITES_S),
                        "contrôle : fenêtres notées"
                    );
                    continue;
                }
                let from = if pas == "A" { from_a } else { from_b };
                let (code, v) = t3c_json(panel_data(State(st.clone()), Extension(au.clone()), Path(id), t3c_q(from)).await).await;
                assert_eq!(code, 503, "contrôle : 503 ({pas}) : {v}");
                println!("{CV3_APPEL}{} {pas}", v["id"].as_str().unwrap_or_default());
            }
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args(["--exact", "--nocapture", "--test-threads=1", "tests::indisponibilite_de_panneau_une_ligne_par_minute::cv3_route_le_compte_nomme_sa_classe_et_ne_compte_qu_elle"])
            .env(CV3_ENFANT_CLASSE_NOMMEE, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let (stdout, stderr) = cv3_sorties_de_l_enfant(&sortie);
        let appels = cv3_appels_et_fins(&stdout, &stderr);
        assert_eq!(appels.len(), 9, "contrôle : neuf appels relevés : {stdout}");
        // Recalcul depuis le journal : pour chaque ligne écrite, les appels de SA classe tus depuis la ligne précédente de
        // sa classe ; le champ nomme cette classe et dit ce nombre, ou est absent quand il est nul.
        let mut tus: HashMap<String, u64> = HashMap::new();
        for (classe, fin) in &appels {
            let n = tus.entry(classe.clone()).or_insert(0);
            match fin {
                None => *n += 1,
                Some(f) => {
                    let etiquette = if classe == "A" { "resultat_non_ecrit" } else { "echec_phrase_du_produit" };
                    let attendu = if *n == 0 { String::new() } else { cv3_champ(etiquette, *n) };
                    assert_eq!(f, &attendu, "la ligne de la classe {classe} dit les appels de SA classe tus depuis SA ligne précédente, et la nomme :\n{stderr}");
                    *n = 0;
                }
            }
        }
        // Et la suite EXACTE, écrite en clair : la ligne du résultat qui suit la ligne de l'échec porte ses deux tus à lui.
        let fins: Vec<Option<String>> = appels.iter().map(|(_, f)| f.clone()).collect();
        let attendues = vec![
            Some(String::new()),
            None,
            None,
            Some(String::new()),
            Some(cv3_champ("resultat_non_ecrit", 2)),
            None,
            None,
            Some(cv3_champ("echec_phrase_du_produit", 1)),
            Some(cv3_champ("resultat_non_ecrit", 1)),
        ];
        assert_eq!(fins, attendues, "suite des lignes, classe nommée et compte de la classe :\n{stderr}");
    }

    // ---------------------------------------------------------------------------------
    // (8) LA CLASSE DE CHAQUE PHRASE FIXE, ET UNE LIGNE LUE PAR CLASSE.
    // ---------------------------------------------------------------------------------
    #[test]
    fn cv3_chaque_phrase_fixe_a_sa_classe_et_chaque_classe_son_etiquette() {
        use crate::handlers::query::{CAUSE_REQUETE_NON_SERVIE_BASE_ILLISIBLE, CAUSE_REQUETE_NON_SERVIE_BASE_OCCUPEE};
        let f = ClasseDIndisponibilite::de_l_ecriture_refusee;
        assert_eq!(f(None), ClasseDIndisponibilite::ResultatNonEcrit, "aucun échec porté : résultat");
        assert_eq!(f(Some(CAUSE_REQUETE_NON_SERVIE_BASE_ILLISIBLE)), ClasseDIndisponibilite::EchecBaseIllisible, "base illisible");
        assert_eq!(f(Some(CAUSE_REQUETE_NON_SERVIE_BASE_OCCUPEE)), ClasseDIndisponibilite::EchecBaseOccupee, "base occupée");
        assert_eq!(f(Some(REQUETE_REJETEE_PAR_LE_MOTEUR)), ClasseDIndisponibilite::EchecRefusDuMoteur, "refus du moteur");
        assert_eq!(f(Some(panneau_avoue::PHRASE_SERVIE_D_UNE_TACHE_ECHOUEE)), ClasseDIndisponibilite::EchecDeLaTache, "tâche échouée");
        assert_eq!(f(Some("exécution échouée ")), ClasseDIndisponibilite::EchecPhraseDuProduit, "phrase voisine d'une phrase fixe : produit");
        assert_eq!(f(Some(CV3_PHRASE)), ClasseDIndisponibilite::EchecPhraseDuProduit, "phrase du produit");
        let table = [
            (ClasseDIndisponibilite::ResultatNonEcrit, "resultat_non_ecrit"),
            (ClasseDIndisponibilite::EchecBaseIllisible, "echec_base_illisible"),
            (ClasseDIndisponibilite::EchecBaseOccupee, "echec_base_occupee"),
            (ClasseDIndisponibilite::EchecRefusDuMoteur, "echec_refus_du_moteur"),
            (ClasseDIndisponibilite::EchecDeLaTache, "echec_de_la_tache"),
            (ClasseDIndisponibilite::EchecPhraseDuProduit, "echec_phrase_du_produit"),
        ];
        for (classe, etiquette) in table {
            assert_eq!(classe.etiquette(), etiquette, "étiquette stable de {classe:?}");
            assert!(etiquette.is_ascii(), "étiquette ASCII : {etiquette}");
        }
    }

    #[tokio::test]
    async fn cv3_route_chaque_classe_a_sa_ligne_et_son_etiquette() {
        use crate::handlers::query::{CAUSE_REQUETE_NON_SERVIE_BASE_ILLISIBLE, CAUSE_REQUETE_NON_SERVIE_BASE_OCCUPEE};
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // panel_data lit load_config()
        // Une phrase portée par l'écriture refusée par classe de l'ensemble fermé (`None` : le résultat d'un calcul réussi).
        let phrases: [Option<&str>; 6] = [
            None,
            Some(CAUSE_REQUETE_NON_SERVIE_BASE_ILLISIBLE),
            Some(CAUSE_REQUETE_NON_SERVIE_BASE_OCCUPEE),
            Some(REQUETE_REJETEE_PAR_LE_MOTEUR),
            Some(panneau_avoue::PHRASE_SERVIE_D_UNE_TACHE_ECHOUEE),
            Some(CV3_PHRASE),
        ];
        if std::env::var(CV3_ENFANT_SIX_CLASSES).is_ok() {
            let (st, _dir) = mk_mode1_state();
            let t = CV3_ALPHA;
            let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(au_super("op-cv3")), Json(json!({ "id": t, "name": t })))
                .await;
            assert_eq!(r.status().as_u16(), 201, "contrôle : tenant créé");
            let handle = st.tenants.handle_for(t).expect("contrôle : base du tenant");
            let id = cv3_semer(&handle.lock());
            cv3_refuser(&handle.lock());
            let from = now() - 86_400;
            let fp = query_fingerprint(CV3_SQL, false);
            let rk = env_range_key(None, &cache_range_key(from, 0, now()));
            let au = au_tadmin("adm", t);
            // Trois tours des six classes : le premier écrit une ligne par classe, le deuxième (même minute) est tu et
            // compté sur chaque classe, le troisième (fenêtres antidatées) écrit une ligne par classe avec SON compte.
            for tour in 0..3 {
                if tour == 2 {
                    assert!(
                        panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), id, now() - 2 * FENETRE_DES_INDISPONIBILITES_DITES_S),
                        "contrôle : fenêtres notées"
                    );
                }
                for (i, phrase) in phrases.iter().enumerate() {
                    let refusee = now() - 1;
                    let refus = match phrase {
                        None => panneau_avoue::cache_ecrire_dit(&handle.lock(), id, &rk, &fp, refusee, "{}"),
                        Some(p) => panneau_avoue::cache_ecrire_l_echec_dit(&handle.lock(), id, &rk, &fp, refusee, refusee, "{}", p),
                    };
                    assert!(refus.is_err(), "contrôle : écriture refusée (tour {tour}, classe {i})");
                    let (code, v) = t3c_json(panel_data(State(st.clone()), Extension(au.clone()), Path(id), t3c_q(from)).await).await;
                    assert_eq!(code, 503, "contrôle : 503 (tour {tour}, classe {i}) : {v}");
                    println!("{CV3_APPEL}{} {tour}:{i}", v["id"].as_str().unwrap_or_default());
                }
            }
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args(["--exact", "--nocapture", "--test-threads=1", "tests::indisponibilite_de_panneau_une_ligne_par_minute::cv3_route_chaque_classe_a_sa_ligne_et_son_etiquette"])
            .env(CV3_ENFANT_SIX_CLASSES, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let (stdout, stderr) = cv3_sorties_de_l_enfant(&sortie);
        let appels = cv3_appels_et_fins(&stdout, &stderr);
        assert_eq!(appels.len(), 18, "contrôle : dix-huit appels relevés : {stdout}");
        let etiquettes =
            ["resultat_non_ecrit", "echec_base_illisible", "echec_base_occupee", "echec_refus_du_moteur", "echec_de_la_tache", "echec_phrase_du_produit"];
        for (repere, fin) in &appels {
            let (tour, i) = repere.split_once(':').expect("repère tour:classe");
            let i: usize = i.parse().expect("indice de classe");
            let attendu = match tour {
                "0" => Some(String::new()),
                "1" => None,
                _ => Some(cv3_champ(etiquettes[i], 1)),
            };
            assert_eq!(
                fin, &attendu,
                "classe {} (tour {tour}) : chaque classe a SA ligne, sa fenêtre et son compte, nommée par son étiquette :\n{stderr}",
                etiquettes[i]
            );
        }
    }

    // ---------------------------------------------------------------------------------
    // (9) L'OUBLI À LA DESTRUCTION : TOUS LES PANNEAUX DE LA BASE.
    // ---------------------------------------------------------------------------------
    #[test]
    fn cv3_base_detruite_oublie_tous_ses_panneaux() {
        let detruite = "/cv3-inexistant/detruite-deux-panneaux.db";
        let n = now();
        for id in [7, 8] {
            assert_eq!(panneau_avoue::dire_une_indisponibilite_de_la_base(detruite, id, CV3_RESULTAT, n), Some(0), "fixture : panneau {id} dit");
            assert_eq!(panneau_avoue::dire_une_indisponibilite_de_la_base(detruite, id, CV3_RESULTAT, n + 1), None, "fixture : panneau {id} tu");
        }
        panneau_avoue::oublier_les_registres_d_une_base_detruite(detruite);
        for id in [7, 8] {
            assert_eq!(
                panneau_avoue::dire_une_indisponibilite_de_la_base(detruite, id, CV3_RESULTAT, n + 2),
                Some(0),
                "base recréée, panneau {id} : sa première ligne sort aussitôt, sans fenêtre ni compte hérités"
            );
        }
        panneau_avoue::oublier_les_registres_d_une_base_detruite(detruite);
    }

    // ---------------------------------------------------------------------------------
    // (10) LA BORNE : UNE CLÉ CONNUE, REGISTRE PLEIN, NE RETIRE RIEN.
    // ---------------------------------------------------------------------------------
    #[test]
    fn cv3_borne_cle_connue_ne_retire_rien() {
        let mut r: HashMap<CleDIndisponibilite, IndisponibiliteDite> = HashMap::new();
        let n = BORNE_DES_INDISPONIBILITES_DITES as i64;
        for i in 0..n {
            assert_eq!(noter_une_indisponibilite(&mut r, ("b".to_string(), i, CV3_RESULTAT), 10_000 + i), Some(0), "fixture : panneau {i}");
        }
        let plus_ancienne = ("b".to_string(), 0, CV3_RESULTAT);
        // La plus récente, revue dans sa fenêtre : tue et comptée, rien n'est retiré.
        let recente = ("b".to_string(), n - 1, CV3_RESULTAT);
        assert_eq!(noter_une_indisponibilite(&mut r, recente.clone(), 10_000 + n), None, "clé connue dans sa fenêtre : tue");
        assert_eq!(r.len(), BORNE_DES_INDISPONIBILITES_DITES, "clé connue tue, registre plein : rien n'est retiré");
        assert!(r.contains_key(&plus_ancienne), "clé connue tue : la plus ancienne reste");
        assert_eq!(r[&recente].tues, 1, "clé connue tue : comptée");
        // Une clé connue dont la fenêtre est écoulée : écrite avec son compte, rien n'est retiré non plus.
        let voisine = ("b".to_string(), 1, CV3_RESULTAT);
        assert_eq!(noter_une_indisponibilite(&mut r, voisine, 10_000 + n + FENETRE_DES_INDISPONIBILITES_DITES_S), Some(0), "clé connue écrite");
        assert_eq!(r.len(), BORNE_DES_INDISPONIBILITES_DITES, "clé connue écrite, registre plein : rien n'est retiré");
        assert!(r.contains_key(&plus_ancienne), "clé connue écrite : la plus ancienne reste");
    }

    // ---------------------------------------------------------------------------------
    // (11) PAR LA ROUTE : LE COMPTE N'EST PAS REMIS À ZÉRO QUAND LE PANNEAU REDEVIENT DISPONIBLE.
    // ---------------------------------------------------------------------------------
    #[tokio::test]
    async fn cv3_route_compte_garde_au_retour_a_la_disponibilite() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // panel_data lit load_config()
        if std::env::var(CV3_ENFANT_RETOUR).is_ok() {
            let (st, _dir) = mk_mode1_state();
            let t = CV3_ALPHA;
            let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(au_super("op-cv3")), Json(json!({ "id": t, "name": t })))
                .await;
            assert_eq!(r.status().as_u16(), 201, "contrôle : tenant créé");
            let handle = st.tenants.handle_for(t).expect("contrôle : base du tenant");
            let id = cv3_semer(&handle.lock());
            cv3_refuser(&handle.lock());
            let from = now() - 86_400;
            let fp = query_fingerprint(CV3_SQL, false);
            let rk = env_range_key(None, &cache_range_key(from, 0, now()));
            assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), id, &rk, &fp, now() - 3, "{}").is_err(), "contrôle : écriture refusée");
            let au = au_tadmin("adm", t);
            let demander = || panel_data(State(st.clone()), Extension(au.clone()), Path(id), t3c_q(from));
            // Une ligne, puis deux tues.
            for _ in 0..3 {
                let (code, v) = t3c_json(demander().await).await;
                assert_eq!(code, 503, "contrôle : 503 : {v}");
                println!("{CV3_APPEL}{} indisponible", v["id"].as_str().unwrap_or_default());
            }
            // Le panneau redevient disponible : l'écriture réussit, le panneau est servi.
            handle.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
            assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), id, &rk, &fp, now(), "{\"columns\":[],\"rows\":[]}").is_ok(), "contrôle : écriture réussie");
            let (code, v) = t3c_json(demander().await).await;
            assert_eq!(code, 200, "contrôle : panneau disponible : {v}");
            // Rechute, fenêtre écoulée : la ligne de la rechute porte les deux tues d'avant la disponibilité. Le retour de
            // l'antidatation n'est pas jugé ici : une entrée retirée se voit à la ligne (sortie entière, sans compte).
            handle.lock().execute(panneau_avoue::SQL_INVALIDE_UN_PANNEAU, params![id]).expect("contrôle : ligne de cache retirée");
            cv3_refuser(&handle.lock());
            assert!(panneau_avoue::cache_ecrire_dit(&handle.lock(), id, &rk, &fp, now() - 1, "{}").is_err(), "contrôle : écriture refusée (rechute)");
            let gardee = panneau_avoue::antidater_l_indisponibilite_dite(&handle.lock(), id, now() - 2 * FENETRE_DES_INDISPONIBILITES_DITES_S);
            let (code, v) = t3c_json(demander().await).await;
            assert_eq!(code, 503, "contrôle : 503 de la rechute : {v}");
            println!("{CV3_APPEL}{} rechute(entree_gardee={gardee})", v["id"].as_str().unwrap_or_default());
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args(["--exact", "--nocapture", "--test-threads=1", "tests::indisponibilite_de_panneau_une_ligne_par_minute::cv3_route_compte_garde_au_retour_a_la_disponibilite"])
            .env(CV3_ENFANT_RETOUR, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let (stdout, stderr) = cv3_sorties_de_l_enfant(&sortie);
        let appels = cv3_appels_et_fins(&stdout, &stderr);
        let fins: Vec<Option<String>> = appels.iter().map(|(_, f)| f.clone()).collect();
        assert_eq!(appels.len(), 4, "contrôle : quatre appels indisponibles relevés : {stdout}");
        assert_eq!(fins[..3].to_vec(), vec![Some(String::new()), None, None], "contrôle : une ligne puis deux tues :\n{stderr}");
        assert_eq!(
            fins[3],
            Some(cv3_champ("resultat_non_ecrit", 2)),
            "rechute après un retour à la disponibilité : le compte n'est pas remis à zéro, la ligne porte les deux tues d'avant ({}) :\n{stderr}",
            appels[3].0
        );
    }

    // =================================================================================
    // `P10.32-o` — LA LIGNE D'UNE LECTURE REFUSÉE DE LA LIGNE DE CACHE EST BORNÉE (nature `LigneNonLue`).
    //
    // LE DÉFAUT : la branche `LectureDeCache::NonLue` de `serve_swr` écrivait sa ligne `[<id>] [panel] WARN ligne de cache
    // NON LUE …` à CHAQUE interrogation, alors que les lignes voisines (ligne illisible, écriture refusée) sortaient au plus
    // une fois par panneau, par classe de cause et par durée du cache (`dire_une_ligne_de_panneau`).
    // CE QUE CES TÉMOINS JUGENT :
    //  (dnl-1) la lecture refusée note la classe de sa cause dans sa propre famille (`LectureRefusee`), jamais dans celle
    //          de la ligne illisible ;
    //  (dnl-2) par la ROUTE `panel_data`, mode 1, sous un autorisateur qui refuse la lecture de `panel_cache.payload` :
    //          la première interrogation écrit la ligne ENTIÈRE (texte écrit ici, la cause du moteur relue par une sonde) ;
    //          les suivantes de la durée du cache n'écrivent rien et servent le même 503 `cache_non_lu` (corps égal hors
    //          identifiant et instants), chacune avec son identifiant, rafraîchissement armé à chacune ; une fenêtre
    //          ouverte depuis moins d'une durée du cache (horloge réelle) reste tue, depuis plus d'une durée elle écrit ;
    //          une cause de classe neuve (table renommée : « no such table ») écrit aussitôt, puis se tait ;
    //  (dnl-3) deux panneaux d'une même base, et deux tenants au même numéro de panneau : chacun sa fenêtre.
    // MUTANTS (variable de mutation sous `cfg!(test)`, retirés avant le commit) : DNL_SANS_BORNE, DNL_TU_SERT_CHAUFFE, DNL_TU_SANS_RAFRAICHISSEMENT,
    // DNL_TTL_INFINI, DNL_SANS_CLASSE, DNL_PANNEAU_ZERO, DNL_BASE_PRINCIPALE, DNL_LIGNE_CITE_REQUETE.
    // CE QU'ILS NE TIENNENT PAS : aucun compte des interrogations tues n'est écrit (l'identifiant d'une interrogation tue
    // n'a pas de ligne) ; le registre est perdu au redémarrage.
    // =================================================================================
    const DNL_ENFANT: &str = "DNL_ENFANT_LIGNE_NON_LUE_BORNEE";
    const DNL_REFUS_AUTORISATEUR: &str = "access to panel_cache.payload is prohibited [code étendu 23]";
    const DNL_ATTENDU: &str = "DNL-ATTENDU:";
    const DNL_FILTRE: &str = "] [panel] WARN ligne de cache NON LUE, panneau #";

    #[test]
    fn dnl_lecture_refusee_note_la_classe_de_sa_propre_famille() {
        use crate::handlers::panneau_avoue::FamilleDeCause;
        let conn = Connection::open_in_memory().expect("fixture : base");
        conn.execute_batch(
            "CREATE TABLE panel_cache(panel_id INTEGER, range_key TEXT, query_fp TEXT, computed_at INTEGER, payload TEXT);",
        )
        .expect("fixture : table");
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "panel_cache", column_name: "payload" } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let issue = panneau_avoue::cache_lire_dit(&conn, 41, "rk", "fp");
        assert!(matches!(issue, panneau_avoue::LectureDeCache::NonLue(_)), "contrôle : lecture refusée");
        assert_eq!(
            panneau_avoue::cause_observee(&conn, 41, FamilleDeCause::LectureRefusee).as_deref(),
            Some("code étendu 23"),
            "la classe de la lecture refusée est notée dans sa famille"
        );
        assert_eq!(panneau_avoue::cause_observee(&conn, 41, FamilleDeCause::LectureIllisible), None, "rien dans la famille illisible");
    }

    /// Refuse la lecture de la charge de la ligne de cache, et l'écriture du coût mesuré (un coût connu ferait servir le
    /// panneau en direct, hors de `serve_swr`, après le premier rafraîchissement).
    fn dnl_refuser_la_lecture(conn: &Connection) {
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "panel_cache", column_name: "payload" } => Authorization::Deny,
            AuthAction::Insert { table_name: "panel_cost" } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
    }

    fn dnl_refuser_le_cout_seul(conn: &Connection) {
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Insert { table_name: "panel_cost" } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
    }

    /// La cause d'une lecture refusée, sans son rang, relue par une sonde sur la même base (la sonde compte aussi).
    fn dnl_cause_du_moteur(conn: &Connection, id: i64, rk: &str, fp: &str) -> String {
        match panneau_avoue::cache_lire_dit(conn, id, rk, fp) {
            panneau_avoue::LectureDeCache::NonLue(c) => c.split(" (lecture de cache ratée n° ").next().unwrap_or("").to_string(),
            _ => panic!("contrôle : la sonde voit une lecture refusée"),
        }
    }

    /// La ligne attendue, ENTIÈRE, écrite ici.
    fn dnl_ligne(cid: &str, id: i64, t: &str, cause: &str, rang: u64) -> String {
        format!(
            "[{cid}] [panel] WARN ligne de cache NON LUE, panneau #{id}, tenant \"{t}\" : {cause} (lecture de cache ratée n° {rang} \
             depuis le démarrage) — refus de lecture nommé servi en 503 (sans `warming`), rafraîchissement armé si le panneau compile"
        )
    }

    /// Une interrogation par la route : statut, identifiant, corps sans identifiant ni instants, rafraîchissement armé.
    async fn dnl_appel(st: &AppState, t: &str, id: i64, from: i64, rk: &str) -> (u16, String, Value, bool) {
        t3c_attendre_la_tache(st).await;
        let (code, mut v) = t3c_json(panel_data(State(st.clone()), Extension(au_tadmin("adm", t)), Path(id), t3c_q(from)).await).await;
        // Runtime d'un seul fil : la tâche armée n'a pas encore tourné, sa place en vol est encore prise.
        let arme = st.panel_refresh_inflight.lock().contains(&(id, rk.to_string()));
        let cid = v["id"].as_str().unwrap_or_default().to_string();
        v.as_object_mut().map(|o| o.remove("id"));
        v["stats"]["coverage"].as_object_mut().map(|o| (o.remove("calcule_a"), o.remove("horizon_ts")));
        (code, cid, v, arme)
    }

    #[tokio::test]
    async fn dnl_route_ligne_non_lue_une_fois_par_duree_du_cache_et_par_classe() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read(); // panel_data lit load_config()
        if std::env::var(DNL_ENFANT).is_ok() {
            let (st, _dir) = mk_mode1_state();
            let (ta, tb) = ("dnl-alpha", "dnl-beta");
            for t in [ta, tb] {
                let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(au_super("op-dnl")), Json(json!({ "id": t, "name": t })))
                    .await;
                assert_eq!(r.status().as_u16(), 201, "contrôle : tenant {t} créé");
            }
            let from = now() - 86_400;
            let rk = env_range_key(None, &cache_range_key(from, 0, now()));
            let fp = query_fingerprint(CV3_SQL, false);
            let ha = st.tenants.handle_for(ta).expect("contrôle : base alpha");
            let hb = st.tenants.handle_for(tb).expect("contrôle : base beta");
            let id = cv3_semer(&ha.lock());
            let id_b = cv3_semer(&hb.lock());
            assert_eq!(id, id_b, "contrôle : même numéro de panneau dans les deux tenants");
            let ttl = panel_cache_ttl(&ha.lock(), id, panel_serve_cfg_de(&load_config()).0);
            assert!(ttl > 20, "prémisse : le cache des panneaux est actif ({ttl})");
            dnl_refuser_la_lecture(&ha.lock());
            dnl_refuser_la_lecture(&hb.lock());
            let cause_a = dnl_cause_du_moteur(&ha.lock(), id, &rk, &fp);
            assert_eq!(cause_a, DNL_REFUS_AUTORISATEUR, "contrôle : cause de l'autorisateur");
            let mut attendus: Vec<String> = Vec::new();
            let mut tous: Vec<(String, Value)> = Vec::new();
            let jouer = |st: &AppState, t: &'static str, id: i64, cause: &str, dite: bool, repere: &'static str| {
                let (st, cause, rk) = (st.clone(), cause.to_string(), rk.clone());
                async move {
                    let rang = panneau_avoue::lectures_de_cache_refusees() + 1;
                    let (code, cid, v, arme) = dnl_appel(&st, t, id, from, &rk).await;
                    assert_eq!(code, 503, "{repere} : 503 : {v}");
                    assert!(!cid.is_empty(), "{repere} : identifiant servi : {v}");
                    assert!(arme, "{repere} : rafraîchissement armé");
                    (cid.clone(), v, dite.then(|| dnl_ligne(&cid, id, t, &cause, rang)))
                }
            };
            let mut noter = |(cid, v, l): (String, Value, Option<String>), attendus: &mut Vec<String>| {
                attendus.extend(l);
                tous.push((cid, v));
            };
            noter(jouer(&st, ta, id, &cause_a, true, "a1 première").await, &mut attendus);
            noter(jouer(&st, ta, id, &cause_a, false, "a2 tue").await, &mut attendus);
            noter(jouer(&st, ta, id, &cause_a, false, "a3 tue").await, &mut attendus);
            // Fenêtre ouverte depuis MOINS d'une durée du cache (horloge réelle) : tue.
            panneau_avoue::antidater_la_ligne_dite(&ha.lock(), id, panneau_avoue::NatureDeLigneDite::LigneNonLue, now() - ttl + 10);
            noter(jouer(&st, ta, id, &cause_a, false, "a4 tue, fenêtre ouverte").await, &mut attendus);
            // Fenêtre ouverte depuis PLUS d'une durée du cache : écrite.
            panneau_avoue::antidater_la_ligne_dite(&ha.lock(), id, panneau_avoue::NatureDeLigneDite::LigneNonLue, now() - ttl - 1);
            noter(jouer(&st, ta, id, &cause_a, true, "a5 après une durée du cache").await, &mut attendus);
            noter(jouer(&st, ta, id, &cause_a, false, "a6 tue").await, &mut attendus);
            // Un SECOND panneau de la même base, fenêtre du premier ouverte : sa propre première ligne, puis tu.
            let id2 = cv3_semer(&ha.lock());
            assert_ne!(id2, id, "contrôle : second panneau");
            noter(jouer(&st, ta, id2, &cause_a, true, "p2 première").await, &mut attendus);
            noter(jouer(&st, ta, id2, &cause_a, false, "p2 tue").await, &mut attendus);
            // L'AUTRE TENANT, même numéro de panneau, fenêtre d'alpha ouverte : sa propre première ligne, puis tu.
            noter(jouer(&st, tb, id_b, &cause_a, true, "beta première").await, &mut attendus);
            noter(jouer(&st, tb, id_b, &cause_a, false, "beta tue").await, &mut attendus);
            // CLASSE NEUVE sur alpha (table renommée : la lecture est refusée par le moteur, autre code) : écrite aussitôt,
            // dans la fenêtre de la première classe, puis tue.
            dnl_refuser_le_cout_seul(&ha.lock());
            ha.lock().execute_batch("ALTER TABLE panel_cache RENAME TO panel_cache_dnl").expect("fixture : table renommée");
            let cause_n = dnl_cause_du_moteur(&ha.lock(), id, &rk, &fp);
            assert_ne!(cause_n, cause_a, "contrôle : cause neuve");
            noter(jouer(&st, ta, id, &cause_n, true, "a7 classe neuve").await, &mut attendus);
            noter(jouer(&st, ta, id, &cause_n, false, "a8 classe neuve revue, tue").await, &mut attendus);
            // Le corps servi est le même à chaque interrogation, dite ou tue (hors identifiant et instants) : la cause
            // nommée, aucune ligne, aucune chauffe, la raison `cache_non_lu` ; chaque identifiant est le sien.
            let reference = tous[0].1.clone();
            assert_eq!(reference["error"], json!(crate::handlers::dashboards::CAUSE_LIGNE_DE_CACHE_DU_PANNEAU_NON_LUE), "cause : {reference}");
            assert_eq!(reference["rows"], json!([]), "aucune ligne : {reference}");
            assert!(reference.get("warming").is_none(), "aucune chauffe : {reference}");
            assert_eq!(reference["stats"]["coverage"]["reason"], json!("cache_non_lu"), "raison : {reference}");
            for (i, (_, v)) in tous.iter().enumerate() {
                assert_eq!(v, &reference, "appel {i} : le corps servi ne change pas");
            }
            let mut cids: Vec<&String> = tous.iter().map(|(c, _)| c).collect();
            cids.sort();
            cids.dedup();
            assert_eq!(cids.len(), tous.len(), "chaque interrogation a son identifiant");
            t3c_attendre_la_tache(&st).await;
            for l in &attendus {
                println!("{DNL_ATTENDU}{l}");
            }
            return;
        }
        let sortie = std::process::Command::new(std::env::current_exe().expect("binaire de test"))
            .args([
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "tests::indisponibilite_de_panneau_une_ligne_par_minute::dnl_route_ligne_non_lue_une_fois_par_duree_du_cache_et_par_classe",
            ])
            .env(DNL_ENFANT, "1")
            .output()
            .expect("ré-exécution du binaire de test");
        let (stdout, stderr) = cv3_sorties_de_l_enfant(&sortie);
        let mut attendus: Vec<String> = stdout.lines().filter_map(|l| l.split_once(DNL_ATTENDU)).map(|(_, a)| a.to_string()).collect();
        let mut vus: Vec<String> = stderr.lines().filter(|l| l.contains(DNL_FILTRE)).map(str::to_string).collect();
        attendus.sort();
        vus.sort();
        assert_eq!(attendus.len(), 5, "contrôle : cinq lignes attendues : {stdout}");
        assert_eq!(vus, attendus, "une ligne entière par panneau, par base, par classe et par durée du cache, aucune autre :\n{stderr}");
    }
}
