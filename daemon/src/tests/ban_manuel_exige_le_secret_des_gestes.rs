// =====================================================================================
// `P11.25-a` — LA POSE MANUELLE D'UN BAN (`POST /api/netban`) EXIGE LE DROIT D'ADMINISTRATEUR ET LE SECRET DES GESTES.
//
// Décision de l'exploitant du 2026-12-04 : la console pose un ban manuel, sous le droit d'administrateur ET le secret
// des gestes (`P10.24-m`). AVANT : un administrateur sans l'en-tête `x-plume-secret-des-gestes` posait le ban (200,
// ligne `net_ban`, entrée du cache, ligne `netban.add`). APRÈS : `netban_add` juge le secret par
// `exiger_le_secret_des_gestes`, après le droit et la validation du corps, avant la connexion et toute écriture.
//
// Chaque témoin passe par le ROUTEUR RÉEL (Basic de l'administrateur de configuration, ou du lecteur `vwr`), sauf le
// refus de l'éditeur, joué par le point d'entrée (le routeur le refuse plus tôt, au rôle). Les corps sont comparés en
// entier ; « rien d'écrit » = aucune ligne `net_ban`, aucune entrée du cache, aucune ligne `netban.*` au registre.
//
// MUTANTS JOUÉS (interrupteurs temporaires retirés avant le commit), chacun vu rouge :
//   `cw2_sans_secret` (le jugement du secret sauté) -> cw2_sans_en_tete_refuse_et_rien_n_est_ecrit,
//   cw2_secret_faux_refuse_compte_et_freine, cw2_sans_secret_configure_refus_nomme ;
//   `cw2_secret_apres_ecriture` (le secret jugé après la pose) -> cw2_sans_en_tete_refuse_et_rien_n_est_ecrit,
//   cw2_sans_secret_configure_refus_nomme (la ligne net_ban est écrite) ;
//   `cw2_secret_avant_validation` (le secret jugé avant la validation de l'adresse) ->
//   cw2_corps_irrecevable_juge_avant_le_secret ;
//   `cw2_libelle_bavard` (l'adresse visée et la raison dans le libellé du geste) -> cw2_secret_faux_refuse_compte_et_freine ;
//   « ban manuel » retiré de la phrase « absent » -> cw2_les_phrases_de_refus_nomment_le_ban_manuel.
// =====================================================================================
mod cw2_ban_manuel_exige_le_secret_des_gestes {
    use super::*;
    use crate::secret_des_gestes::{SourceDuSecretDesGestes, ENTETE_DU_SECRET_DES_GESTES, SECRET_DES_GESTES_DE_TEST};

    /// Un secret qui n'est pas celui de l'état de test (ni la forme d'un jeton réel).
    const CW2_SECRET_FAUX: &str = "ce-n-est-pas-le-secret-cw2";
    /// La clé du frein : le principal du secret pour l'administrateur de configuration, depuis la boucle locale.
    const CW2_PRINCIPAL_DU_FREIN: &str = "<secret-des-gestes:root>";
    const CW2_ADRESSE_DU_PAIR: &str = "127.0.0.1";

    fn cw2_admin() -> String {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("root:rootpw1234567"))
    }

    fn cw2_preparer() {
        netban_cache().write().clear();
        crate::ledger::declarer_la_liste_pour_ce_temoin();
    }

    async fn cw2_envoyer(addr: std::net::SocketAddr, methode: &str, chemin: &str, authz: &str, secret: Option<&str>, corps: &str) -> (u16, Value, String) {
        let mut entetes: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
        if let Some(s) = secret {
            entetes.push((ENTETE_DU_SECRET_DES_GESTES, s));
        }
        let (code, brut) = router_probe_envoi(addr, methode, chemin, Some(authz), &entetes, corps).await;
        let (tete, c) = brut.split_once("\r\n\r\n").unwrap_or(("", ""));
        let octets: Vec<u8> = if tete.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            shell_decouper(c.as_bytes()).unwrap_or_else(|| panic!("trame chunked incomplète : {brut}"))
        } else {
            c.as_bytes().to_vec()
        };
        let texte = String::from_utf8_lossy(&octets).into_owned();
        (code, serde_json::from_str(&texte).unwrap_or_else(|_| json!({ "_texte": texte })), brut)
    }

    async fn cw2_poser(addr: std::net::SocketAddr, authz: &str, secret: Option<&str>, ip: &str, ttl: Option<i64>) -> (u16, Value, String) {
        let mut corps = json!({ "ip": ip, "reason": "cw2" });
        if let Some(t) = ttl {
            corps["ttl_s"] = json!(t);
        }
        cw2_envoyer(addr, "POST", "/api/netban", authz, secret, &corps.to_string()).await
    }

    fn cw2_compte(st: &AppState, sql: &str) -> i64 {
        st.db.lock().query_row(sql, [], |r| r.get(0)).unwrap_or_else(|e| panic!("fixture : `{sql}` se lit ({e})"))
    }

    fn cw2_echecs_comptes(st: &AppState) -> u32 {
        st.auth_fails
            .lock()
            .get(&(CW2_PRINCIPAL_DU_FREIN.to_string(), CW2_ADRESSE_DU_PAIR.to_string()))
            .map(|f| f.count)
            .unwrap_or(0)
    }

    /// Rien de la pose : ni ligne `net_ban`, ni entrée du cache pour `ip`, ni ligne `netban.*` au registre.
    fn cw2_rien_d_ecrit(st: &AppState, ip: &str, geste: &str) {
        assert_eq!(cw2_compte(st, "SELECT COUNT(*) FROM net_ban"), 0, "{geste} : aucune ligne net_ban");
        assert!(!net_ban_is_blocked(ip, now()), "{geste} : le cache ne bloque pas {ip}");
        assert_eq!(cw2_compte(st, "SELECT COUNT(*) FROM ledger WHERE kind LIKE 'netban%'"), 0, "{geste} : aucune ligne netban.* au registre");
    }

    fn cw2_refus_du_secret(code: u16, v: &Value, cause: &str, texte_attendu: &str, geste: &str) {
        assert_eq!(code, 403, "{geste} : refus attendu, lu {code} {v}");
        assert_eq!(v, &json!({ "error": texte_attendu, "cause": cause }), "{geste} : le corps entier du refus");
    }

    /// CE QU'IL TIENT : un administrateur sans l'en-tête du secret -> 403 `secret_des_gestes_absent`, corps entier ; rien
    /// n'est écrit (net_ban, cache, registre) et aucun échec n'est compté (un en-tête absent n'est pas un essai). Contrôle
    /// positif : la même demande AVEC le secret pose le ban — la fixture sait le poser.
    #[tokio::test]
    async fn cw2_sans_en_tete_refuse_et_rien_n_est_ecrit() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let _g = NETBAN_TEST_LOCK.lock();
        cw2_preparer();
        let (st, _base) = router_test_state("cw2-sans-en-tete");
        st.db.lock().execute_batch("DELETE FROM net_ban; DELETE FROM ledger;").unwrap();
        let addr = router_serve(st.clone()).await;
        let ip = "203.0.113.231";

        let (code, v, _) = cw2_poser(addr, &cw2_admin(), None, ip, Some(600)).await;
        cw2_refus_du_secret(code, &v, "secret_des_gestes_absent", crate::secret_des_gestes::TEXTE_SECRET_DES_GESTES_ABSENT, "sans en-tête");
        cw2_rien_d_ecrit(&st, ip, "sans en-tête");
        assert_eq!(cw2_compte(&st, "SELECT COUNT(*) FROM ledger"), 0, "sans en-tête : rien n'est inscrit au registre, pas même un essai");
        assert_eq!(cw2_echecs_comptes(&st), 0, "sans en-tête : aucun échec compté au frein");

        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(SECRET_DES_GESTES_DE_TEST), ip, Some(600)).await;
        assert_eq!((code, v["issue_du_ban"].clone()), (200, json!("pose")), "contrôle : avec le secret, le ban est posé : {v}");
        assert_eq!(cw2_compte(&st, "SELECT COUNT(*) FROM net_ban"), 1, "contrôle : la ligne net_ban est écrite");
        assert!(net_ban_is_blocked(ip, now()), "contrôle : le cache bloque");
        netban_cache().write().clear();
    }

    /// CE QU'IL TIENT : un secret FAUX -> 403 `secret_des_gestes_faux` (corps entier), compté au frein de la connexion
    /// sur le couple (auteur, adresse) et inscrit au registre `secret_des_gestes` ; rien de la pose n'est écrit. Au seuil
    /// (abaissé à deux), même le BON secret reçoit 429 avec `Retry-After`, sans examen, et rien n'est écrit.
    #[tokio::test]
    async fn cw2_secret_faux_refuse_compte_et_freine() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let _g = NETBAN_TEST_LOCK.lock();
        cw2_preparer();
        let (mut st, _base) = router_test_state("cw2-faux");
        st.lock_threshold = 2;
        st.db.lock().execute_batch("DELETE FROM net_ban; DELETE FROM ledger;").unwrap();
        let addr = router_serve(st.clone()).await;
        let ip = "203.0.113.232";

        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(CW2_SECRET_FAUX), ip, Some(600)).await;
        cw2_refus_du_secret(code, &v, "secret_des_gestes_faux", crate::secret_des_gestes::TEXTE_SECRET_DES_GESTES_FAUX, "premier faux");
        assert_eq!(cw2_echecs_comptes(&st), 1, "le premier faux est compté au frein");
        assert_eq!(cw2_compte(&st, "SELECT COUNT(*) FROM ledger WHERE kind = 'secret_des_gestes'"), 1, "le premier faux est inscrit");
        // La ligne du registre (non purgeable) et celle du journal portent le même texte : le libellé du geste, jamais
        // l'adresse visée ni la raison (texte libre) — ni le secret présenté.
        let detail: String = st
            .db
            .lock()
            .query_row("SELECT detail FROM ledger WHERE kind = 'secret_des_gestes'", [], |r| r.get(0))
            .expect("fixture : la ligne secret_des_gestes se lit");
        assert_eq!(
            detail,
            format!("secret des gestes FAUX présenté par 'root' depuis {CW2_ADRESSE_DU_PAIR} pour « pose manuelle d'un ban HTTP » — geste refusé, rien n'est écrit"),
            "le registre nomme le geste, sans l'adresse visée {ip}, la raison ni le secret"
        );
        cw2_rien_d_ecrit(&st, ip, "premier faux");

        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(CW2_SECRET_FAUX), ip, Some(600)).await;
        cw2_refus_du_secret(code, &v, "secret_des_gestes_faux", crate::secret_des_gestes::TEXTE_SECRET_DES_GESTES_FAUX, "second faux");
        assert_eq!(cw2_echecs_comptes(&st), 2, "le second faux est compté");

        let (code, v, brut) = cw2_poser(addr, &cw2_admin(), Some(SECRET_DES_GESTES_DE_TEST), ip, Some(600)).await;
        assert_eq!(code, 429, "au seuil, le bon secret n'est pas examiné : {v}");
        assert_eq!(v, json!({ "error": crate::secret_des_gestes::TEXTE_SECRET_DES_GESTES_VERROUILLE }), "le corps entier du frein");
        assert!(brut.to_ascii_lowercase().contains("\r\nretry-after: "), "le délai du frein est servi : {brut}");
        cw2_rien_d_ecrit(&st, ip, "freiné");
        assert_eq!(cw2_compte(&st, "SELECT COUNT(*) FROM ledger WHERE kind = 'secret_des_gestes'"), 2, "le refus freiné n'est pas un essai de plus");
        netban_cache().write().clear();
    }

    /// CE QU'IL TIENT : sans fichier du secret, même le bon secret -> 403 `secret_des_gestes_non_configure`, phrase
    /// nommée qui dit comment le poser ; jamais un repli permissif, rien n'est écrit.
    #[tokio::test]
    async fn cw2_sans_secret_configure_refus_nomme() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let _g = NETBAN_TEST_LOCK.lock();
        cw2_preparer();
        let (mut st, _base) = router_test_state("cw2-non-configure");
        st.secret_des_gestes = Arc::new(SourceDuSecretDesGestes::NonConfiguree);
        st.db.lock().execute_batch("DELETE FROM net_ban; DELETE FROM ledger;").unwrap();
        let addr = router_serve(st.clone()).await;
        let ip = "203.0.113.233";

        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(SECRET_DES_GESTES_DE_TEST), ip, None).await;
        assert_eq!(code, 403, "non configuré : refus attendu ({v})");
        assert_eq!(v["cause"], json!("secret_des_gestes_non_configure"), "la cause du contrat : {v}");
        let mut cles: Vec<&String> = v.as_object().map(|o| o.keys().collect()).unwrap_or_default();
        cles.sort();
        assert_eq!(cles, vec!["cause", "error"], "le corps porte exactement error et cause : {v}");
        let phrase = v["error"].as_str().unwrap_or("");
        assert!(phrase.starts_with("GESTE REFUSÉ, LE SECRET DES GESTES N'EST PAS CONFIGURÉ"), "la phrase nommée : {phrase}");
        assert!(phrase.contains("PLUME_GESTURE_SECRET_FILE"), "la phrase dit comment le poser : {phrase}");
        cw2_rien_d_ecrit(&st, ip, "non configuré");
        netban_cache().write().clear();
    }

    /// CE QU'IL TIENT : avec le bon secret, les trois issues de la pose sont celles d'avant le lot, corps ENTIER et
    /// ligne `netban.add` entière : `pose` (adresse neuve, échéance relue en base), `allonge` (ban plus court d'un autre
    /// auteur), `conserve` (ban permanent d'un autre auteur, échéance `null` qui tient).
    #[tokio::test]
    async fn cw2_secret_juste_les_trois_issues_inchangees() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let _g = NETBAN_TEST_LOCK.lock();
        cw2_preparer();
        let (st, _base) = router_test_state("cw2-issues");
        st.db.lock().execute_batch("DELETE FROM net_ban; DELETE FROM ledger;").unwrap();
        let addr = router_serve(st.clone()).await;
        let echeance = |ip: &str| -> Option<i64> {
            st.db.lock().query_row("SELECT expires_ts FROM net_ban WHERE ip = ?1", params![ip], |r| r.get(0)).unwrap()
        };
        let registre = |ip: &str| -> Vec<String> {
            let c = st.db.lock();
            let mut q = c.prepare("SELECT detail FROM ledger WHERE kind = 'netban.add' AND detail LIKE ?1 ORDER BY id").unwrap();
            let v: Vec<String> = q.query_map(params![format!("{ip} %")], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
            v
        };
        let semer = |ip: &str, expires: Option<i64>| {
            st.db
                .lock()
                .execute("INSERT INTO net_ban(ip, reason, created_ts, expires_ts, created_by, env_id) VALUES (?1, 'avant', 0, ?2, 'bob', 'prod')", params![ip, expires])
                .unwrap();
        };

        // pose
        let ip = "203.0.113.234";
        let avant = now();
        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(SECRET_DES_GESTES_DE_TEST), ip, Some(600)).await;
        let apres = now();
        assert_eq!(code, 200, "pose : {v}");
        let e = echeance(ip).expect("pose : une échéance finie");
        assert!(e >= avant + 600 && e <= apres + 600, "pose : l'échéance demandée ({e})");
        assert_eq!(v, json!({ "ok": true, "ip": ip, "expires_ts": e, "issue_du_ban": "pose" }), "pose : corps entier");
        assert_eq!(registre(ip), vec![format!("{ip} ttl=600 by=root issue=pose")]);

        // allonge
        let ip = "203.0.113.235";
        semer(ip, Some(now() + 60));
        let avant = now();
        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(SECRET_DES_GESTES_DE_TEST), ip, Some(7200)).await;
        let apres = now();
        assert_eq!(code, 200, "allonge : {v}");
        let e = echeance(ip).expect("allonge : une échéance finie");
        assert!(e >= avant + 7200 && e <= apres + 7200, "allonge : l'échéance demandée ({e})");
        assert_eq!(v, json!({ "ok": true, "ip": ip, "expires_ts": e, "issue_du_ban": "allonge" }), "allonge : corps entier");
        assert_eq!(registre(ip), vec![format!("{ip} ttl=7200 by=root issue=allonge")]);

        // conserve
        let ip = "203.0.113.236";
        semer(ip, None);
        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(SECRET_DES_GESTES_DE_TEST), ip, Some(60)).await;
        assert_eq!(code, 200, "conserve : {v}");
        assert_eq!(v, json!({ "ok": true, "ip": ip, "expires_ts": null, "issue_du_ban": "conserve" }), "conserve : corps entier");
        assert_eq!(echeance(ip), None, "conserve : le permanent tient");
        assert_eq!(registre(ip), vec![format!("{ip} ttl=60 by=root issue=conserve tient_jusqu_a=permanent tient_par=bob")]);
        netban_cache().write().clear();
    }

    /// CE QU'IL TIENT : le secret juste ne remplace pas le droit. Le lecteur `vwr`, par le routeur, avec le bon secret
    /// -> 403 du rôle ; un éditeur, par le point d'entrée, avec le bon secret -> 403 « réservé à l'administrateur ». Rien
    /// n'est écrit, aucun essai n'est compté ni inscrit.
    #[tokio::test]
    async fn cw2_non_administrateur_avec_le_secret_refuse() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let _g = NETBAN_TEST_LOCK.lock();
        cw2_preparer();
        let (st, _base) = router_test_state("cw2-non-admin");
        st.db.lock().execute_batch("DELETE FROM net_ban; DELETE FROM ledger;").unwrap();
        let addr = router_serve(st.clone()).await;
        let ip = "203.0.113.237";
        let lecteur = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("vwr:viewerpw12345"));

        let (code, v, _) = cw2_poser(addr, &lecteur, Some(SECRET_DES_GESTES_DE_TEST), ip, Some(600)).await;
        assert_eq!((code, v), (403, json!({ "_texte": "lecture seule (rôle viewer)" })), "lecteur avec le secret : le refus du rôle, entier");
        cw2_rien_d_ecrit(&st, ip, "lecteur");

        let editeur = AuthUser {
            name: "eve".into(), role: "editor".into(), tenant: "default".into(), is_superadmin: false,
            method: "basic".into(), csrf: String::new(), env: None,
        };
        let r = netban_add(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(editeur), Json(json!({ "ip": ip, "ttl_s": 600 }))).await;
        let code = r.status().as_u16();
        let octets = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        let corps: Value = serde_json::from_slice(&octets).unwrap_or_else(|_| json!({ "_texte": String::from_utf8_lossy(&octets) }));
        assert_eq!((code, corps), (403, json!({ "error": "réservé à l'administrateur" })), "éditeur avec le secret : le refus du droit, entier");
        cw2_rien_d_ecrit(&st, ip, "éditeur");
        assert_eq!(cw2_compte(&st, "SELECT COUNT(*) FROM ledger"), 0, "non-administrateurs : aucun essai inscrit");
        netban_cache().write().clear();
    }

    /// CE QU'IL TIENT (L'ORDRE) : le secret est jugé APRÈS la validation de l'adresse. Une adresse protégée puis une
    /// adresse illisible, avec un secret FAUX -> 400, aucun échec compté ni inscrit (un corps irrecevable n'engage aucun
    /// essai). Contrôle positif : une adresse recevable avec le même secret faux est comptée et inscrite.
    #[tokio::test]
    async fn cw2_corps_irrecevable_juge_avant_le_secret() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let _g = NETBAN_TEST_LOCK.lock();
        cw2_preparer();
        let (st, _base) = router_test_state("cw2-ordre");
        st.db.lock().execute_batch("DELETE FROM net_ban; DELETE FROM ledger;").unwrap();
        let addr = router_serve(st.clone()).await;
        let inscrits = || cw2_compte(&st, "SELECT COUNT(*) FROM ledger WHERE kind = 'secret_des_gestes'");

        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(CW2_SECRET_FAUX), "127.0.0.1", Some(600)).await;
        assert_eq!(code, 400, "adresse protégée + secret faux : le corps est refusé d'abord ({v})");
        assert_eq!(v, json!({ "error": "IP protégée (loopback/privée/opérateur/passerelle) — ban refusé" }), "le refus de l'adresse, entier");
        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(CW2_SECRET_FAUX), "pas-une-adresse", Some(600)).await;
        assert_eq!((code, v), (400, json!({ "error": "IP invalide" })), "adresse illisible + secret faux");
        assert_eq!((cw2_echecs_comptes(&st), inscrits()), (0, 0), "un corps irrecevable n'engage aucun essai du secret");

        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(CW2_SECRET_FAUX), "203.0.113.238", Some(600)).await;
        assert_eq!((code, v["cause"].clone()), (403, json!("secret_des_gestes_faux")), "contrôle : adresse recevable, secret faux ({v})");
        assert_eq!((cw2_echecs_comptes(&st), inscrits()), (1, 1), "contrôle : l'essai est compté et inscrit");
        netban_cache().write().clear();
    }

    /// CE QU'IL TIENT : les phrases de refus du secret des gestes (non configuré, absent), communes à tous les gestes
    /// gardés, NOMMENT le ban manuel : l'administrateur refusé sur `POST /api/netban` y lit le geste qu'il fait, et non
    /// une liste d'accès posés qui ne le contient pas.
    #[test]
    fn cw2_les_phrases_de_refus_nomment_le_ban_manuel() {
        use crate::secret_des_gestes::{TEXTE_SECRET_DES_GESTES_ABSENT, TEXTE_SECRET_DES_GESTES_NON_CONFIGURE};
        for (nom, texte) in [("non configuré", TEXTE_SECRET_DES_GESTES_NON_CONFIGURE), ("absent", TEXTE_SECRET_DES_GESTES_ABSENT)] {
            assert!(texte.contains("ban manuel"), "phrase « {nom} » : le ban manuel n'est pas nommé : {texte}");
        }
    }

    /// CE QU'IL TIENT : la liste (`GET /api/netban`) et la levée (`DELETE /api/netban/{ip}`) n'exigent pas le secret —
    /// sans l'en-tête, la liste rend le ban posé et la levée le retire (`retires` = 1).
    #[tokio::test]
    async fn cw2_liste_et_levee_sans_le_secret() {
        let _env = VERROU_ENV_PROCESSUS.read();
        let _g = NETBAN_TEST_LOCK.lock();
        cw2_preparer();
        let (st, _base) = router_test_state("cw2-liste-levee");
        st.db.lock().execute_batch("DELETE FROM net_ban; DELETE FROM ledger;").unwrap();
        let addr = router_serve(st.clone()).await;
        let ip = "203.0.113.239";
        let (code, v, _) = cw2_poser(addr, &cw2_admin(), Some(SECRET_DES_GESTES_DE_TEST), ip, None).await;
        assert_eq!(code, 200, "fixture : le ban se pose avec le secret ({v})");

        let (code, v, _) = cw2_envoyer(addr, "GET", "/api/netban", &cw2_admin(), None, "").await;
        assert_eq!(code, 200, "liste sans le secret : {v}");
        assert_eq!(v["bans"].as_array().map(|b| b.iter().filter(|x| x["ip"] == json!(ip)).count()), Some(1), "la liste rend le ban : {v}");

        let (code, v, _) = cw2_envoyer(addr, "DELETE", &format!("/api/netban/{ip}"), &cw2_admin(), None, "").await;
        assert_eq!(code, 200, "levée sans le secret : {v}");
        assert_eq!(v["retires"], json!(1), "la levée retire le ban : {v}");
        assert_eq!(cw2_compte(&st, "SELECT COUNT(*) FROM net_ban"), 0, "la ligne est retirée");
        netban_cache().write().clear();
    }
}
