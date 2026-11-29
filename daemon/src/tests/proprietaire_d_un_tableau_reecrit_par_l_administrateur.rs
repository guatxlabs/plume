// =====================================================================================
// `P11.25-f` — L'ADMINISTRATEUR RÉÉCRIT LE PROPRIÉTAIRE D'UN TABLEAU DE BORD (`POST /api/dashboard/{id}/owner`,
// `dash_owner_set`, handlers/dashboards.rs ; ligne de la table des rôles, rbac.rs `route_min_role`).
//
// AVANT : aucune route ne réécrivait le propriétaire d'un tableau donné. La suppression d'un compte local réattribue ses
// tableaux à l'administrateur qui le supprime (`P10.24-p`), mais un tableau d'une identité de l'annuaire (sans ligne de
// compte) ou dont la colonne porte une valeur d'un type inattendu ne se réparait qu'en le supprimant.
//
// CE QUE CES TÉMOINS TIENNENT (alice et bob éditeurs, carol lectrice, adm administrateur, comptes locaux) :
//   (1) par le ROUTEUR réel : l'administrateur écrit (corps entier servi), la trace d'audit est écrite (registre et
//       événement `plume-config`, à l'octet), la ligne est relue ; ce qui dépend du propriétaire suit (lecture, liste,
//       écriture, panneaux privés et texte des requêtes privées) ; l'instantané déjà capturé reste à qui l'a capturé ;
//   (2) par le routeur : alice (éditrice propriétaire), bob (éditeur non propriétaire), carol (lectrice) reçoivent le refus
//       de la table des rôles, le même sur un tableau existant et sur un identifiant absent, et rien n'est écrit ni tracé ;
//       la route de modification d'un tableau reste à l'éditeur ;
//   (3) par la route SEULE (le gestionnaire monté sans la couche d'authentification) : la porte du gestionnaire refuse
//       un éditeur et un lecteur, de même sur un tableau existant et absent ;
//   (4) propriétaire ou visibilité d'un type inattendu : le propriétaire est réparé en texte, l'ancien est dit non établi
//       et jamais recopié, la visibilité n'est pas touchée ;
//   (5) trace refusée (déclencheur sur le registre, puis sur l'événement) : 503 nommé, rien n'est écrit ;
//   (6) corps malformés et noms qu'aucune identité ne porte : 400 nommé, rien n'est écrit ; les bords de la forme d'un nom
//       que l'en-tête du SSO peut présenter, blanc en tête ou en fin compris ;
//   (7) absent 404 ; lecture de la ligne refusée, `BEGIN` refusé, compte des panneaux refusé, `COMMIT` refusé : 503 nommés ;
//   (8) propriétaire inchangé : succès dit, ni écriture ni trace ;
//   (9) `owner_known` : chaque source de connaissance, la lecture manquée dite non établie, la lecture qui trouve
//       l'emportant sur celle qui manque ;
//  (10) le cache d'un panneau ne dépend pas du lecteur : l'ancien propriétaire perd l'accès, le nouveau est servi du
//       même cache ;
//  (11) multi-tenant, deux tenants réels : seul le tenant de l'appelant est touché ; la connaissance par le plan de
//       contrôle pour l'administrateur du tenant (droit sur le tenant, droit sur un autre tenant, lecture refusée) ; un nom
//       qui n'est que super-administrateur lui est inconnu, voir (16) ;
//  (12) l'écriture du propriétaire refusée, ou sans effet (aucune ligne touchée) : 503 nommé, rien n'est écrit ni tracé ;
//  (13) un nom vu par l'inventaire des accès sous une autre méthode que le SSO est connu ;
//  (14) le tableau d'une identité SSO de forme courriel lui est retiré puis rendu ; un nom de compte hors de la forme d'un
//       en-tête est admis, un nom inconnu hors forme refusé, une connaissance non lue rend un 503 nommé ;
//  (15) un nom sans compte posé propriétaire : la réponse (`name_held_without_account`, `account_consequence`) et
//       l'audit disent que sa création locale, et sa fédération s'il n'a jamais été présenté par l'annuaire, sont
//       refusées — la lecture même que jugent ces deux gestes ;
//  (16) multi-tenant, deux tenants réels : l'administrateur d'un tenant reçoit pour un nom qui n'est que
//       super-administrateur, un nom tenu hors de la table, un nom qui n'existe que dans un autre tenant ou dans la base
//       `default`, à l'octet (statut, en-têtes, corps, trace), ce que reçoit un nom inconnu de même forme, 400 compris ;
//       le droit sur son tenant lui reste, sa lecture refusée dite non établie ; un super-administrateur appelant garde
//       la lecture du plan de contrôle et des noms hors de la table ;
//  (17) multi-tenant dégradé (aucun plan de contrôle) : l'étendue suit le mode, pas la présence du plan ;
//  (18) un tableau semé (propriétaire NULL) : ancien servi et tracé vide, sans cause, puis le tableau repris ;
//  (19) les deux comptes servis (panneaux privés, requêtes privées) diffèrent, dans la réponse et dans l'audit ;
//  (20) par le routeur réel, en HTTP/2 (h2c), un en-tête du SSO présente un nom à blanc en tête et en fin, servi et
//       consigné tel quel ; l'inventaire perdu, son tableau lui est rendu sous ce nom ;
//  (21) la phrase de la création locale d'un nom tenu (`account_consequence`) dit le refus que la création réelle rend :
//       409 de ce qu'il tient, forme (courriel, préfixe réservé : 400), plan de contrôle (409 de l'identité de plateforme) ;
//       sous plan, la forme est jugée avant le plan (un courriel : 400), et l'identité de la démonstration reçoit la
//       phrase du plan, qui réserve les noms réservés, puis son propre 409 ;
//  (22) la création d'un compte local au nom vide ou fait de blancs : 400 de la forme, rien d'écrit dans les comptes.
//
// MUTATIONS (sous `cfg!(test)`, armées par la variable de mutation de l'exécuteur, vues rouges puis retirées) :
// `CO1_PORTE_GEST` (porte du gestionnaire retirée) -> (3) ; `CO1_TABLE` (ligne de la table retirée) -> (2) ;
// `CO1_AUDIT_HORS_TX` (trace écrite après le `COMMIT`) -> (5) ; `CO1_FORME` (forme non jugée) -> (6) ;
// `CO1_INCHANGE` (pas de branche « inchangé ») -> (8) ; `CO1_ANCIEN_COPIE` (ancien propriétaire d'un type inattendu
// recopié) -> (4) ; `CO1_LECTURE_ABSENT` (lecture ratée servie comme absente) -> (7) ; `CO1_COMPTES` (tous les panneaux
// comptés) -> (1) ; `CO1_COMPTES_ERR` (compte refusé lu zéro) -> (7) ; `CO1_K_CONFIG`, `CO1_K_ASSISTANT`, `CO1_K_USER`,
// `CO1_K_ACCES` (une source retirée) -> (9) ; `CO1_K_ERR_INCONNU` (lecture manquée lue « inconnu ») -> (9), (11) ;
// `CO1_K_ERR_PRIME` (lecture manquée l'emporte) -> (9) ; `CO1_K_PLAN` (plan de contrôle ignoré), `CO1_K_PLAN_TENANT`
// (droit sur n'importe quel tenant) -> (11) ; `CO1_UPD_AVALE` -> (12) ;
// `CO1_K_ACCES_SSO` -> (13) ; `CO1_FORME_ANCIENNE`, `CO1_FORME_TOUT`, `CO1_HORS_FORME_CONNU_REFUSE`, `CO1_NON_JUGE_400`
// -> (14) ; `CO1_TENUE_FAUX`, `CO1_TENUE_AVANT` -> (15) ; `CO1_TENUE_ERR_FAUX` -> (9) ; `CO1B_SUPER_REMIS`,
// `CO1B_HORS_TABLE_REMIS`, `CO1B_AUTRE_TENANT`, `CO1B_PLAN_SANS_TENANT`, `CO1B_TOUJOURS_TENANT`, `CO1B_LECTURE_JETEE` -> (16) ;
// `CO1B_HORS_TABLE_REMIS`, `CO1B_ETENDUE_PAR_LE_PLAN` -> (17) ; `CO1B_ETENDUE_SANS_LE_MODE` -> (9) ;
// `CO1B_NULL_INATTENDU` -> (18) ; `CO1B_COMPTES_ECHANGES` -> (19) ; `CO1B_NON_JUGE_ADMIS`, `CO1B_NON_JUGE_400` -> (14),
// (16) ; `CO1C_FORME_SANS_BLANC_DE_BORD` (blanc en tête ou en fin refusé, la forme de d86f5f5c) -> (6), (20) ;
// `CO1C_PHRASE_UNIQUE` (la phrase du 409 servie pour tout nom tenu, la forme d'avant) -> (11), (14), (16), (21) ;
// `CO1C_PHRASE_SANS_PLAN` -> (11), (16), (21) ; `CO1C_PHRASE_SANS_PREFIXE` -> (21) ; `VM_PH_ORDRE` (le
// plan jugé avant la forme) -> (21) ; `VM_PH_SOUS_PLAN_SANS_RESERVE` (la phrase sous plan sans la réserve des noms
// réservés) -> (11), (16), (21) ; `VM_FL_VIDE` (le vide admis par la forme) -> (22).
//
// CE QU'ILS NE TIENNENT PAS : la console n'offre pas ce geste ; aucun navigateur réel n'est joué ; que les noms tenus
// hors de la table (état en mémoire du démon, sans lecture de base) ne soient pas CONSULTÉS pour l'administrateur d'un
// tenant n'a pas d'observation propre : seul ce qu'il en reçoit est tenu, par (16) et (17).
// =====================================================================================
mod proprietaire_d_un_tableau_reecrit_par_l_administrateur {
    use super::*;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};

    const CO1_MDP: &str = "co1pw1234567";
    /// Un identifiant qu'aucun tableau ne porte.
    const CO1_ABSENT: i64 = 999_999;
    const CO1_INVALIDE: &str = "PROPRIÉTAIRE INVALIDE : `owner` vaut le nom d'une identité, un texte non vide de caractères ASCII imprimables (espace et tabulation compris, en tête et en fin aussi : la forme d'un nom que l'en-tête du SSO peut présenter), ou un nom que le démon connaît déjà (compte ou inventaire des accès de ce tenant, droit sur ce tenant ; et, pour l'exploitant de l'installation, son administrateur) — rien n'est écrit.";
    const CO1_NOM_NON_JUGE: &str = "PROPRIÉTAIRE NON ÉCRIT, NOM NON JUGÉ : ce nom n'a pas la forme d'un nom que l'en-tête du SSO peut présenter, et la table des comptes, l'inventaire des accès ou le plan de contrôle n'a pas pu être lu pour dire si le démon le connaît — ce n'est PAS « nom invalide ». RIEN n'est écrit. Réessayez ; si le refus persiste, ces tables sont illisibles.";
    const CO1_TENU: &str = "ce nom n'a pas de ligne dans la table des comptes et tient désormais ce tableau de bord (`name_held_without_account`) : tant qu'il tient des lignes sans compte, la création d'un compte local de ce nom est refusée (409, détail `ce_que_le_nom_tient`) — un nom réservé, administrateur de configuration ou identité de la démonstration, l'est de toute façon, pour sa propre cause —, et sa fédération (OIDC, SAML, LDAP) aussi, sauf si l'annuaire l'a déjà présenté par les en-têtes (`vu_par_l_annuaire`).";
    /// Un nom hors de la forme d'un compte local : sa création est refusée par sa forme, non par ce qu'il tient.
    const CO1_TENU_HORS_FORME_LOCALE: &str = "ce nom n'a pas de ligne dans la table des comptes et tient désormais ce tableau de bord (`name_held_without_account`). Aucun compte local de ce nom ne se crée, avec ou sans ce tableau : il est hors de la forme d'un compte local (lettres et chiffres ASCII, `.`, `_`, `-`, sans le préfixe réservé `eng-cred-`). Tant qu'il tient des lignes sans compte, sa fédération (OIDC, SAML, LDAP) est refusée, sauf si l'annuaire l'a déjà présenté par les en-têtes (`vu_par_l_annuaire`).";
    /// Sous plan de contrôle : aucune création locale, quel que soit ce que le nom tient ; un nom réservé est refusé pour
    /// sa propre cause, que la phrase réserve sans dire si le nom posé l'est.
    const CO1_TENU_SOUS_PLAN: &str = "ce nom n'a pas de ligne dans la table des comptes et tient désormais ce tableau de bord (`name_held_without_account`). Aucun compte local ne se crée dans ce tenant, avec ou sans ce tableau : sa création est refusée, l'identité vit dans le plan de contrôle (409, identité de plateforme) — un nom réservé, administrateur de configuration ou identité de la démonstration, l'est de toute façon, pour sa propre cause. Tant qu'il tient des lignes sans compte, sa fédération (OIDC, SAML, LDAP) est refusée, sauf si l'annuaire l'a déjà présenté par les en-têtes (`vu_par_l_annuaire`).";
    /// La réserve des noms réservés, la même dans la phrase du mode 0 et dans celle du plan de contrôle.
    const CO1_RESERVE_DES_NOMS_RESERVES: &str = "— un nom réservé, administrateur de configuration ou identité de la démonstration, l'est de toute façon, pour sa propre cause";
    const CO1_TENU_NON_ETABLI: &str = "ce que le nom tient sans compte n'est pas établi : la table des comptes, l'inventaire des accès ou une table d'objets n'a pas pu être lu — ce n'est PAS « rien de tenu ». S'il n'a pas de compte, la création d'un compte local de ce nom et sa fédération peuvent être refusées. Le propriétaire est écrit.";
    const CO1_NON_LU: &str = "PROPRIÉTAIRE NON ÉCRIT, TABLEAU DE BORD NON LU : la base n'a pas rendu ce tableau de bord (son propriétaire) — ce n'est PAS une absence, c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : le propriétaire est celui d'avant. Réessayez ; si le refus persiste, la table des tableaux de bord est illisible.";
    const CO1_INCHANGE: &str = "PROPRIÉTAIRE INCHANGÉ : la base n'a pas pris l'écriture du propriétaire, le compte de ses panneaux privés ou sa trace d'audit, et la transaction est annulée — le propriétaire est celui d'avant et aucune trace n'est écrite : pas de changement de droit sans trace. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
    const CO1_TX: &str = "PROPRIÉTAIRE INCHANGÉ : la base n'a pas pris la transaction du changement de propriétaire (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur l'écrivain) — RIEN n'est écrit. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";
    const CO1_PRECEDENT: &str = "propriétaire précédent non établi : la colonne portait une valeur d'un type inattendu, qui n'est pas recopiée ; elle est remplacée par le nom écrit.";
    const CO1_CONNAISSANCE: &str = "connaissance du compte non établie : la table des comptes, l'inventaire des accès ou le plan de contrôle n'a pas pu être lu — ce n'est PAS « compte inconnu ». Le propriétaire est écrit.";
    const CO1_CONSEQUENCE: &str = "les panneaux privés (`private_panels`) et les requêtes privées (`private_query_panels`) de ce tableau de bord sont désormais servis au nouveau propriétaire, et ne le sont plus à l'ancien.";
    /// Le jeton d'un instantané semé (64 chiffres hexadécimaux, la forme que `snapshot_get` admet).
    const CO1_JETON_DE_CAPTURE: &str = "c01c01c01c01c01c01c01c01c01c01c01c01c01c01c01c01c01c01c01c01c01c";
    /// La requête du panneau à requête privée : son texte n'est servi qu'au propriétaire.
    const CO1_REQUETE_PRIVEE: &str = "search co1marque | stats count";

    /// Les identifiants d'une fixture : un tableau privé d'alice et un tableau commun d'alice, chacun avec un panneau
    /// commun, un panneau privé et un panneau commun à requête privée.
    struct Jeu {
        prive: i64,
        commun: i64,
        p_prive: i64,
    }

    fn co1_etat(tag: &str) -> (AppState, crate::tmp_possede::TmpDb, Jeu) {
        let (st, p) = router_test_state(&format!("co1-{tag}"));
        let h = hash_pw(CO1_MDP).expect("fixture : empreinte");
        let jeu = {
            let c = st.db.lock();
            c.execute_batch("DELETE FROM panel; DELETE FROM dashboard; DELETE FROM view_dashboard; DELETE FROM view; DELETE FROM dashboard_snapshot;")
                .expect("fixture : base vide");
            for (nom, role) in [("alice", "editor"), ("bob", "editor"), ("carol", "viewer"), ("adm", "admin")] {
                c.execute("INSERT INTO user(name,hash,role) VALUES(?1,?2,?3)", params![nom, h, role]).expect("fixture : compte");
            }
            let tableau = |nom: &str, vis: &str| -> i64 {
                c.execute("INSERT INTO dashboard(name,created,owner,visibility) VALUES(?1,1000,'alice',?2)", params![nom, vis]).expect("fixture : tableau");
                c.last_insert_rowid()
            };
            let (prive, commun) = (tableau("privé d'alice", "private"), tableau("commun d'alice", "shared"));
            let mut p_prive = 0;
            for t in [prive, commun] {
                for (titre, vis, qpriv, requete) in [
                    ("commun", "shared", 0, "search | stats count"),
                    ("privé", "private", 0, "search | stats count"),
                    ("requête privée", "shared", 1, CO1_REQUETE_PRIVEE),
                ] {
                    c.execute(
                        "INSERT INTO panel(dashboard_id,title,query,is_soql,viz,visibility,query_private,position) VALUES(?1,?2,?3,1,'table',?4,?5,0)",
                        params![t, titre, requete, vis, qpriv],
                    )
                    .expect("fixture : panneau");
                    if t == prive && titre == "privé" {
                        p_prive = c.last_insert_rowid();
                    }
                }
            }
            Jeu { prive, commun, p_prive }
        };
        (st, p, jeu)
    }

    fn co1_ecrire(st: &AppState, sql: &str) {
        st.db.lock().execute_batch(sql).unwrap_or_else(|e| panic!("fixture : `{sql}` doit passer ({e})"));
    }

    fn co1_texte(st: &AppState, sql: &str) -> String {
        st.db.lock().query_row(sql, [], |r| r.get(0)).unwrap_or_else(|e| panic!("relecture `{sql}` : {e}"))
    }

    fn co1_compte(st: &AppState, sql: &str) -> i64 {
        st.db.lock().query_row(sql, [], |r| r.get(0)).unwrap_or_else(|e| panic!("relecture `{sql}` : {e}"))
    }

    /// Les tableaux (propriétaire et visibilité en hexadécimal, type compris), relus d'un coup.
    fn co1_empreinte(st: &AppState) -> String {
        co1_texte(
            st,
            "SELECT COALESCE(group_concat(x, ';'), '') FROM (SELECT 'd'||id||'|'||name||'|'||typeof(owner)||':'||hex(owner)||'|'||typeof(visibility)||':'||hex(visibility) AS x FROM dashboard ORDER BY id)",
        )
    }

    /// Les traces du geste : maillons du registre et événements `plume-config`.
    fn co1_traces(st: &AppState) -> (i64, i64) {
        (
            co1_compte(st, "SELECT COUNT(*) FROM ledger WHERE kind='config.dashboard.owner_change'"),
            co1_compte(st, "SELECT COUNT(*) FROM event WHERE source='plume-config'"),
        )
    }

    fn co1_authz(nom: &str) -> String {
        format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("{nom}:{CO1_MDP}")))
    }

    async fn co1_envoi(addr: std::net::SocketAddr, qui: &str, methode: &str, chemin: &str, corps: &str) -> (u16, String) {
        let en_json = [("Content-Type", "application/json")];
        let entetes: &[(&str, &str)] = if corps.is_empty() { &[] } else { &en_json };
        router_probe_envoi(addr, methode, chemin, Some(&co1_authz(qui)), entetes, corps).await
    }

    /// Le geste, par le routeur réel, au nom de `qui`.
    async fn co1_poser(addr: std::net::SocketAddr, qui: &str, id: i64, corps: &str) -> (u16, String) {
        co1_envoi(addr, qui, "POST", &format!("/api/dashboard/{id}/owner"), corps).await
    }

    /// Le gestionnaire SEUL, monté sur sa route sans la couche d'authentification : l'identité est posée telle quelle.
    async fn co1_route_seule(st: AppState, au: AuthUser) -> std::net::SocketAddr {
        let app = axum::Router::new()
            .route("/api/dashboard/{id}/owner", axum::routing::post(dash_owner_set))
            .layer(axum::Extension(au))
            .with_state(st);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("écoute");
        let addr = l.local_addr().expect("adresse");
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        addr
    }

    async fn co1_poser_seul(addr: std::net::SocketAddr, id: i64, corps: &str) -> (u16, String) {
        router_probe_envoi(addr, "POST", &format!("/api/dashboard/{id}/owner"), None, &[("Content-Type", "application/json")], corps).await
    }

    fn co1_identite(nom: &str, role: &str, tenant: &str) -> AuthUser {
        AuthUser { name: nom.into(), role: role.into(), tenant: tenant.into(), is_superadmin: false, method: "basic".into(), csrf: String::new(), env: None }
    }

    fn co1_sans_date(texte: &str) -> String {
        texte.split("\r\n").filter(|l| !l.to_ascii_lowercase().starts_with("date:")).collect::<Vec<_>>().join("\r\n")
    }

    /// Le corps d'une réponse (découpage `chunked` retiré quand l'en-tête l'annonce).
    fn co1_corps(texte: &str) -> String {
        let Some((entetes, corps)) = texte.split_once("\r\n\r\n") else { return String::new() };
        if !entetes.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            return corps.to_string();
        }
        let (mut reste, mut sortie) = (corps.as_bytes(), Vec::new());
        loop {
            let Some(fin) = reste.windows(2).position(|w| w == b"\r\n") else { panic!("morceau sans taille : {texte}") };
            let taille = usize::from_str_radix(std::str::from_utf8(&reste[..fin]).unwrap_or("").trim(), 16).unwrap_or_else(|_| panic!("taille illisible : {texte}"));
            if taille == 0 {
                break;
            }
            sortie.extend_from_slice(&reste[fin + 2..fin + 2 + taille]);
            reste = &reste[fin + 2 + taille + 2..];
        }
        String::from_utf8_lossy(&sortie).into_owned()
    }

    fn co1_json(texte: &str) -> Value {
        serde_json::from_str(&co1_corps(texte)).unwrap_or_else(|_| panic!("corps JSON attendu : {texte}"))
    }

    /// Un 503 nommé : clés exactes `error` et `id`, phrase entière.
    fn co1_juger_503(quoi: &str, code: u16, t: &str, phrase: &str) {
        let v = co1_json(t);
        let cles: Vec<&str> = v.as_object().map(|o| o.keys().map(|k| k.as_str()).collect()).unwrap_or_default();
        assert_eq!((code, cles, v["error"].as_str()), (503, vec!["error", "id"], Some(phrase)), "{quoi} : le 503 nommé, corps entier : {t}");
    }

    /// Le corps servi d'un changement écrit, entier, vers un nom qui a un compte (rien de tenu sans compte).
    fn co1_attendu(id: i64, owner: &str, previous: Value, connu: Value, requetes: i64, panneaux: i64) -> Value {
        co1_attendu_tenu(id, owner, previous, connu, requetes, panneaux, json!(false))
    }

    /// Ce que tient sans compte un nom qui ne tient que le tableau qu'on vient de lui donner.
    fn co1_tenu(vu_par_l_annuaire: bool) -> Value {
        json!({ "vu_par_l_annuaire": vu_par_l_annuaire, "lignes": { "dashboard": 1 } })
    }

    /// Le même, sous plan de contrôle (mode multi-tenant) : la création locale y est refusée par le mode.
    fn co1_attendu_tenu_sous_plan(id: i64, owner: &str, previous: Value, connu: Value, requetes: i64, panneaux: i64, tenue: Value) -> Value {
        let mut v = co1_attendu_tenu(id, owner, previous, connu, requetes, panneaux, tenue);
        if v["name_held_without_account"].is_object() && v["account_consequence"] == json!(CO1_TENU) {
            v["account_consequence"] = json!(CO1_TENU_SOUS_PLAN);
        }
        v
    }

    /// Le corps servi d'un changement écrit, entier, avec ce que le nom tient sans compte (`false`, détail, `null`).
    fn co1_attendu_tenu(id: i64, owner: &str, previous: Value, connu: Value, requetes: i64, panneaux: i64, tenue: Value) -> Value {
        let mut v = json!({
            "id": id, "owner": owner, "previous_owner": previous, "changed": true, "owner_known": connu,
            "private_query_panels": requetes, "private_panels": panneaux, "consequence": CO1_CONSEQUENCE,
            "name_held_without_account": tenue,
        });
        if v["name_held_without_account"].is_object() {
            let forme_locale = !owner.is_empty() && owner.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) && !owner.starts_with("eng-cred-");
            v["account_consequence"] = json!(if forme_locale { CO1_TENU } else { CO1_TENU_HORS_FORME_LOCALE });
        }
        if v["name_held_without_account"].is_null() {
            v["name_held_without_account_cause"] = json!(CO1_TENU_NON_ETABLI);
        }
        if v["previous_owner"].is_null() {
            v["previous_owner_cause"] = json!(CO1_PRECEDENT);
        }
        if v["owner_known"].is_null() {
            v["owner_known_cause"] = json!(CO1_CONNAISSANCE);
        }
        v
    }

    fn co1_titres(v: &Value) -> Vec<(String, String)> {
        v["panels"]
            .as_array()
            .map(|a| a.iter().map(|p| (p["title"].as_str().unwrap_or("").to_string(), p["query"].as_str().unwrap_or("").to_string())).collect())
            .unwrap_or_default()
    }

    // -------------------------------------------------------------------------------------
    // (1) l'administrateur écrit, la trace est écrite, ce qui dépend du propriétaire suit
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_COMPTES`.
    #[tokio::test]
    async fn co1_administrateur_ecrit_trace_et_la_portee_suit_le_proprietaire() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("ecrit");
        co1_ecrire(
            &st,
            &format!("INSERT INTO dashboard_snapshot(dashboard_id,name,token,data,created,created_by,role_at_capture) VALUES({},'capture','{CO1_JETON_DE_CAPTURE}','{{\"panels\":[]}}',1000,'alice','editor');", jeu.prive),
        );
        let addr = router_serve(st.clone()).await;
        let tout = vec![
            ("commun".to_string(), "search | stats count".to_string()),
            ("privé".to_string(), "search | stats count".to_string()),
            ("requête privée".to_string(), CO1_REQUETE_PRIVEE.to_string()),
        ];
        // Avant : alice lit tout, bob ne lit pas le tableau privé.
        let (code, t) = co1_envoi(addr, "alice", "GET", &format!("/api/dashboard/{}", jeu.prive), "").await;
        assert_eq!((code, co1_titres(&co1_json(&t))), (200, tout.clone()), "contrôle : alice lit son tableau privé : {t}");
        let (code, t) = co1_envoi(addr, "bob", "GET", &format!("/api/dashboard/{}", jeu.prive), "").await;
        assert_eq!((code, co1_corps(&t).as_str()), (404, "dashboard introuvable"), "contrôle : bob ne le lit pas : {t}");

        let (code, t) = co1_poser(addr, "adm", jeu.prive, r#"{"owner":"bob"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(jeu.prive, "bob", json!("alice"), json!(true), 1, 1)), "le corps servi, entier : {t}");
        assert_eq!(co1_texte(&st, &format!("SELECT typeof(owner)||':'||owner FROM dashboard WHERE id={}", jeu.prive)), "text:bob", "relu : le propriétaire écrit");
        // La trace : un maillon, un événement, à l'octet.
        assert_eq!(co1_traces(&st), (1, 1), "une trace au registre, un événement");
        let detail = co1_texte(&st, "SELECT detail FROM ledger WHERE kind='config.dashboard.owner_change'");
        assert_eq!(
            detail,
            format!("tableau de bord #{} : propriétaire 'alice' -> 'bob' par adm (connu du démon) ; 1 requête(s) privée(s), 1 panneau(x) privé(s)", jeu.prive),
            "le maillon du registre"
        );
        let (categorie, severite, message, champs): (String, i64, String, String) = st
            .db
            .lock()
            .query_row("SELECT category,severity,message,fields FROM event WHERE source='plume-config'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .expect("relecture de l'événement");
        assert_eq!(
            (categorie.as_str(), severite, message),
            ("config", 3, format!("propriétaire du tableau de bord #{} modifié ('alice' -> 'bob', connu du démon) par adm", jeu.prive)),
            "l'événement d'audit"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&champs).expect("champs JSON"),
            json!({
                "action": "config.dashboard.owner_change", "kind": "dashboard", "target": jeu.prive, "from": "alice", "to": "bob",
                "owner_known": true, "held_without_account": false, "private_query_panels": 1, "private_panels": 1, "actor": "adm",
            }),
            "les champs de l'événement"
        );

        // Après : bob lit tout, requête privée comprise ; alice reçoit la réponse d'un identifiant absent.
        let (code, t) = co1_envoi(addr, "bob", "GET", &format!("/api/dashboard/{}", jeu.prive), "").await;
        let v = co1_json(&t);
        assert_eq!((code, co1_titres(&v), v["editable"].as_bool()), (200, tout.clone(), Some(true)), "bob lit le tableau : {t}");
        let (code, t) = co1_envoi(addr, "alice", "GET", &format!("/api/dashboard/{}", jeu.prive), "").await;
        let (code_absent, absent) = co1_envoi(addr, "alice", "GET", &format!("/api/dashboard/{CO1_ABSENT}"), "").await;
        assert_eq!((code, co1_sans_date(&t)), (code_absent, co1_sans_date(&absent)), "alice : la réponse de l'absent, à l'octet");
        // La liste suit.
        let (_, t) = co1_envoi(addr, "bob", "GET", "/api/dashboards", "").await;
        let entree = co1_json(&t)["dashboards"].as_array().and_then(|a| a.iter().find(|e| e["id"].as_i64() == Some(jeu.prive)).cloned());
        assert_eq!(entree.map(|e| (e["owner"].clone(), e["editable"].clone(), e["panels"].clone())), Some((json!("bob"), json!(true), json!(3))), "bob : listé : {t}");
        let (_, t) = co1_envoi(addr, "alice", "GET", "/api/dashboards", "").await;
        assert!(co1_json(&t)["dashboards"].as_array().is_some_and(|a| a.iter().all(|e| e["id"].as_i64() != Some(jeu.prive))), "alice : plus listé : {t}");
        // Les portes d'écriture suivent.
        let (code, t) = co1_envoi(addr, "alice", "POST", &format!("/api/dashboard/{}", jeu.prive), r#"{"name":"par alice"}"#).await;
        assert_eq!((code, co1_corps(&t).as_str()), (404, ""), "alice ne modifie plus : {t}");
        let (code, t) = co1_envoi(addr, "bob", "POST", &format!("/api/dashboard/{}", jeu.prive), r#"{"name":"par bob"}"#).await;
        assert_eq!(code, 204, "bob modifie : {t}");
        // L'instantané déjà capturé reste à alice.
        assert_eq!(co1_texte(&st, "SELECT COUNT(*)||':'||created_by FROM dashboard_snapshot"), "1:alice", "l'instantané n'est pas touché");
        let (code, t) = co1_envoi(addr, "alice", "GET", &format!("/api/dashboard-snapshots/{CO1_JETON_DE_CAPTURE}"), "").await;
        assert_eq!(code, 200, "alice lit encore son instantané : {t}");

        // Le tableau commun : alice garde les panneaux communs, sans le texte de la requête privée.
        let (code, t) = co1_poser(addr, "adm", jeu.commun, r#"{"owner":"bob"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(jeu.commun, "bob", json!("alice"), json!(true), 1, 1)), "{t}");
        let (code, t) = co1_envoi(addr, "alice", "GET", &format!("/api/dashboard/{}", jeu.commun), "").await;
        assert_eq!(
            (code, co1_titres(&co1_json(&t))),
            (200, vec![("commun".to_string(), "search | stats count".to_string()), ("requête privée".to_string(), String::new())]),
            "alice : panneaux communs seulement, requête privée masquée : {t}"
        );
        let (code, t) = co1_envoi(addr, "bob", "GET", &format!("/api/dashboard/{}", jeu.commun), "").await;
        assert_eq!((code, co1_titres(&co1_json(&t))), (200, tout), "bob : tout : {t}");
    }

    // -------------------------------------------------------------------------------------
    // (2) la table des rôles : le même refus, existant ou absent, rien d'écrit
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_TABLE`.
    #[tokio::test]
    async fn co1_table_des_roles_refuse_editeurs_et_lecteur_de_meme_existant_ou_absent() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("table");
        let addr = router_serve(st.clone()).await;
        let avant = co1_empreinte(&st);
        let cas = [("alice", "réservé à l'administrateur"), ("bob", "réservé à l'administrateur"), ("carol", "lecture seule (rôle viewer)")];
        for (qui, refus) in cas {
            for corps in [r#"{"owner":"carol"}"#, r#"{"owner":"alice"}"#] {
                let (code, t) = co1_poser(addr, qui, jeu.prive, corps).await;
                let (code_absent, absent) = co1_poser(addr, qui, CO1_ABSENT, corps).await;
                assert_eq!((code, co1_corps(&t).as_str()), (403, refus), "{qui} {corps} : le refus de la table des rôles, en texte : {t}");
                assert_eq!((code, co1_sans_date(&t)), (code_absent, co1_sans_date(&absent)), "{qui} {corps} : le même refus sur l'absent, à l'octet");
                }
        }
        assert_eq!(co1_empreinte(&st), avant, "rien n'est écrit");
        assert_eq!(co1_traces(&st), (0, 0), "rien n'est tracé");
        // La table elle-même, et la route voisine qui reste à l'éditeur.
        assert_eq!(crate::rbac::route_min_role("/api/dashboard/7/owner", true), crate::rbac::MinRole::Admin);
        assert_eq!(crate::rbac::route_min_role("/api/dashboard/7/owner", false), crate::rbac::MinRole::Admin);
        assert_eq!(crate::rbac::route_min_role("/api/dashboard/7", true), crate::rbac::MinRole::Write);
        let (code, t) = co1_envoi(addr, "alice", "POST", &format!("/api/dashboard/{}", jeu.prive), r#"{"name":"renommé"}"#).await;
        assert_eq!(code, 204, "alice modifie encore son tableau : {t}");
    }

    // -------------------------------------------------------------------------------------
    // (3) la porte du gestionnaire, seule
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_PORTE_GEST`.
    #[tokio::test]
    async fn co1_porte_du_gestionnaire_refuse_seule_editeur_et_lecteur() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("gest");
        let avant = co1_empreinte(&st);
        let comptes = [("alice", "editor"), ("carol", "viewer")];
        for (qui, role) in comptes {
            let addr = co1_route_seule(st.clone(), co1_identite(qui, role, "default")).await;
            let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
            let (code_absent, absent) = co1_poser_seul(addr, CO1_ABSENT, r#"{"owner":"bob"}"#).await;
            assert_eq!((code, co1_json(&t)), (403, json!({ "error": "réservé à l'administrateur" })), "{qui} : la porte du gestionnaire : {t}");
            assert_eq!((code, co1_sans_date(&t)), (code_absent, co1_sans_date(&absent)), "{qui} : le même refus sur l'absent, à l'octet");
        }
        assert_eq!(co1_empreinte(&st), avant, "rien n'est écrit");
        assert_eq!(co1_traces(&st), (0, 0), "rien n'est tracé");
        // Contrôle positif : l'administrateur passe la même route.
        let addr = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        assert_eq!(code, 200, "l'administrateur passe : {t}");
    }

    // -------------------------------------------------------------------------------------
    // (4) un propriétaire ou une visibilité d'un type inattendu
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_ANCIEN_COPIE`.
    #[tokio::test]
    async fn co1_proprietaire_d_un_type_inattendu_repare_en_texte_sans_recopier_l_ancien() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        // (étiquette, altération, ancien servi, visibilité attendue après, typée)
        let formes: [(&str, &str, Value, &str); 3] = [
            ("owner-blob", "UPDATE dashboard SET owner=X'6d616c6c6f7279' WHERE id={d};", Value::Null, "text:70726976617465"),
            ("owner-utf8", "UPDATE dashboard SET owner=CAST(X'FF6d616c6c6f7279' AS TEXT) WHERE id={d};", Value::Null, "text:70726976617465"),
            ("vis-blob", "UPDATE dashboard SET visibility=X'70726976617465' WHERE id={d};", json!("alice"), "blob:70726976617465"),
        ];
        for (tag, alteration, ancien, visibilite) in formes {
            let (st, _p, jeu) = co1_etat(tag);
            co1_ecrire(&st, &alteration.replace("{d}", &jeu.prive.to_string()));
            let addr = router_serve(st.clone()).await;
            let (code, t) = co1_poser(addr, "adm", jeu.prive, r#"{"owner":"bob"}"#).await;
            assert_eq!((code, co1_json(&t)), (200, co1_attendu(jeu.prive, "bob", ancien.clone(), json!(true), 1, 1)), "({tag}) le corps servi : {t}");
            assert!(!t.contains("mallory"), "({tag}) l'ancienne valeur n'est pas servie : {t}");
            assert_eq!(
                co1_texte(&st, &format!("SELECT typeof(owner)||':'||owner||'|'||typeof(visibility)||':'||hex(visibility) FROM dashboard WHERE id={}", jeu.prive)),
                format!("text:bob|{visibilite}"),
                "({tag}) propriétaire réparé en texte, visibilité intacte"
            );
            let (detail, message, champs) = (
                co1_texte(&st, "SELECT detail FROM ledger WHERE kind='config.dashboard.owner_change'"),
                co1_texte(&st, "SELECT message FROM event WHERE source='plume-config'"),
                co1_texte(&st, "SELECT fields FROM event WHERE source='plume-config'"),
            );
            let de = if ancien.is_null() { "non établi".to_string() } else { "'alice'".to_string() };
            assert_eq!(
                detail,
                format!("tableau de bord #{} : propriétaire {de} -> 'bob' par adm (connu du démon) ; 1 requête(s) privée(s), 1 panneau(x) privé(s)", jeu.prive),
                "({tag}) le maillon"
            );
            assert!(!detail.contains("mallory") && !message.contains("mallory") && !champs.contains("mallory"), "({tag}) l'ancienne valeur n'est pas tracée");
            assert_eq!(serde_json::from_str::<Value>(&champs).expect("champs")["from"], ancien, "({tag}) `from` dans l'événement");
            if ancien.is_null() {
                // Réparée, la ligne se lit par son nouveau propriétaire.
                let (code, t) = co1_envoi(addr, "bob", "GET", &format!("/api/dashboard/{}", jeu.prive), "").await;
                assert_eq!(code, 200, "({tag}) bob lit le tableau réparé : {t}");
            }
        }
    }

    // -------------------------------------------------------------------------------------
    // (5) la trace refusée annule l'écriture
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_AUDIT_HORS_TX`.
    #[tokio::test]
    async fn co1_trace_refusee_n_ecrit_rien() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let declencheurs = [
            "CREATE TRIGGER co1_refus BEFORE INSERT ON ledger BEGIN SELECT RAISE(ABORT,'co1 refus du registre'); END;",
            "CREATE TRIGGER co1_refus BEFORE INSERT ON event WHEN NEW.source='plume-config' BEGIN SELECT RAISE(ABORT,'co1 refus de l''événement'); END;",
        ];
        for (i, declencheur) in declencheurs.iter().enumerate() {
            let (st, _p, jeu) = co1_etat(&format!("trace-{i}"));
            co1_ecrire(&st, declencheur);
            let addr = router_serve(st.clone()).await;
            let avant = co1_empreinte(&st);
            let (code, t) = co1_poser(addr, "adm", jeu.prive, r#"{"owner":"bob"}"#).await;
            co1_juger_503(&format!("déclencheur {i}"), code, &t, CO1_INCHANGE);
            assert_eq!(co1_empreinte(&st), avant, "déclencheur {i} : le propriétaire est celui d'avant");
            assert_eq!(co1_traces(&st), (0, 0), "déclencheur {i} : aucune trace");
            assert!(st.db.lock().is_autocommit(), "déclencheur {i} : la transaction est fermée");
        }
    }

    // -------------------------------------------------------------------------------------
    // (6) corps malformés et bords de la forme
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_FORME`.
    #[tokio::test]
    async fn co1_corps_malformes_rendent_le_400_nomme_et_n_ecrivent_rien() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("corps");
        let addr = router_serve(st.clone()).await;
        // Inconnus du démon et hors de la forme d'un en-tête : non ASCII, caractères de contrôle.
        let corps: Vec<String> = [
            "{}", r#"{"owner":5}"#, r#"{"owner":null}"#, r#"{"owner":["bob"]}"#, r#"{"owner":""}"#, r#"{"owner":"bøb"}"#,
            r#"{"owner":"b\nob"}"#, r#"{"owner":"bob\r"}"#, r#"{"owner":"b\u0000ob"}"#, r#"{"owner":"b\u007fob"}"#, r#"{"owner":"b\u0085ob"}"#,
            r#"{"proprietaire":"bob"}"#,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let avant = co1_empreinte(&st);
        for c in &corps {
            let (code, t) = co1_poser(addr, "adm", jeu.prive, c).await;
            assert_eq!((code, co1_json(&t)), (400, json!({ "error": CO1_INVALIDE })), "{c} : le 400 nommé : {t}");
        }
        assert_eq!(co1_empreinte(&st), avant, "rien n'est écrit");
        assert_eq!(co1_traces(&st), (0, 0), "rien n'est tracé");
        // Les bords admis : la forme d'un en-tête du SSO, sans borne de longueur (l'en-tête n'en a pas), espace et
        // tabulation dans le nom, en tête et en fin compris (HTTP/2 ne les retire pas, voir (20)), signes ASCII
        // imprimables, forme courriel ; et les trois signes d'un nom de compte.
        let admis = ["a".repeat(129), "b o\tb".to_string(), "~!#$%&'()*+,/:;<=>?@[]^`{|}".to_string(), "bob@example.org".to_string(), "a.b_c-d".to_string()]
            .into_iter()
            .chain([" bob", "bob ", "\tbob", "bob\t", " ", "\t"].map(String::from));
        for nom in admis {
            let (code, t) = co1_poser(addr, "adm", jeu.prive, &json!({ "owner": nom }).to_string()).await;
            assert_eq!((code, co1_json(&t)["owner"].as_str()), (200, Some(nom.as_str())), "{nom:?} : admis : {t}");
            assert_eq!(co1_texte(&st, &format!("SELECT owner FROM dashboard WHERE id={}", jeu.prive)), nom, "{nom:?} : écrit");
        }
        assert_eq!(co1_traces(&st), (11, 11), "une trace par nom admis");
    }

    // -------------------------------------------------------------------------------------
    // (7) absent, lecture refusée, BEGIN refusé, compte refusé, COMMIT refusé
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_LECTURE_ABSENT`, `CO1_COMPTES_ERR`.
    #[tokio::test]
    async fn co1_absent_et_refus_de_la_base_nommes_rien_d_ecrit() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("base");
        let routeur = router_serve(st.clone()).await;
        let (code, t) = co1_poser(routeur, "adm", CO1_ABSENT, r#"{"owner":"bob"}"#).await;
        assert_eq!((code, co1_corps(&t).as_str()), (404, "dashboard introuvable"), "l'absent : {t}");
        let addr = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        let avant = co1_empreinte(&st);

        // La lecture de la ligne refusée.
        st.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "dashboard", column_name: "owner" } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        st.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        co1_juger_503("lecture refusée", code, &t, CO1_NON_LU);

        // Le compte des panneaux privés refusé.
        st.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "panel", column_name: "query_private" } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        st.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        co1_juger_503("compte refusé", code, &t, CO1_INCHANGE);

        // Le BEGIN refusé : une transaction étrangère pendante sur l'écrivain.
        co1_ecrire(&st, "BEGIN");
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        co1_ecrire(&st, "ROLLBACK");
        co1_juger_503("BEGIN refusé", code, &t, CO1_TX);

        // Le COMMIT refusé.
        st.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Transaction { operation: TransactionOperation::Unknown } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        let fermee = st.db.lock().is_autocommit();
        st.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        co1_juger_503("COMMIT refusé", code, &t, CO1_INCHANGE);
        assert!(fermee, "COMMIT refusé : la transaction est fermée");

        assert_eq!(co1_empreinte(&st), avant, "rien n'est écrit");
        assert_eq!(co1_traces(&st), (0, 0), "rien n'est tracé");
        // Contrôle positif : la base rendue, le geste passe.
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        assert_eq!(code, 200, "contrôle : la base rendue, le geste passe : {t}");
    }

    // -------------------------------------------------------------------------------------
    // (8) propriétaire inchangé
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_INCHANGE`.
    #[tokio::test]
    async fn co1_proprietaire_inchange_est_dit_sans_ecriture_ni_trace() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("inchange");
        let addr = router_serve(st.clone()).await;
        let avant = co1_empreinte(&st);
        let (code, t) = co1_poser(addr, "adm", jeu.prive, r#"{"owner":"alice"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, json!({ "id": jeu.prive, "owner": "alice", "changed": false })), "inchangé, dit : {t}");
        assert_eq!(co1_empreinte(&st), avant, "rien n'est écrit");
        assert_eq!(co1_traces(&st), (0, 0), "rien n'est tracé");
    }

    // -------------------------------------------------------------------------------------
    // (9) ce que le démon sait du compte posé
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_K_CONFIG`, `CO1_K_ASSISTANT`, `CO1_K_USER`, `CO1_K_ACCES`, `CO1_K_ERR_INCONNU`, `CO1_K_ERR_PRIME`.
    #[tokio::test]
    async fn co1_connaissance_du_compte_par_chaque_source_et_lecture_manquee_non_etablie() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("connu");
        // erin n'est connue que de l'inventaire des accès ; wiz n'est que l'administrateur de l'assistant ; root, celui de
        // la configuration (`router_test_state`) ; dora de rien.
        co1_ecrire(
            &st,
            "INSERT INTO acces_observe(nom,provenance,role_effectif,origine_du_role,methode,premiere_vue,derniere_vue) VALUES('erin','annuaire externe','editor','groupes de l''annuaire','sso',1000,1000);",
        );
        *st.admin.lock() = Some(("wiz".to_string(), hash_pw(CO1_MDP).expect("fixture : empreinte")));
        assert_eq!(co1_compte(&st, "SELECT COUNT(*) FROM user WHERE name IN ('erin','wiz','root','dora')"), 0, "fixture : aucun de ces noms n'a de compte");
        let addr = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        // (nom, connu, ce qu'il tient sans compte une fois écrit) : seul bob a une ligne de compte ; erin seule a été
        // présentée par l'annuaire.
        let cas = [
            ("dora", json!(false), co1_tenu(false)),
            ("bob", json!(true), json!(false)),
            ("erin", json!(true), co1_tenu(true)),
            ("root", json!(true), co1_tenu(false)),
            ("wiz", json!(true), co1_tenu(false)),
        ];
        let mut precedent = "alice".to_string();
        for (nom, connu, tenue) in &cas {
            let (code, t) = co1_poser_seul(addr, jeu.prive, &format!(r#"{{"owner":"{nom}"}}"#)).await;
            assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu(jeu.prive, nom, json!(precedent), connu.clone(), 1, 1, tenue.clone())), "{nom} : {t}");
            precedent = nom.to_string();
        }
        // La lecture de l'inventaire refusée : un compte de la table reste connu, un nom sans compte n'est pas établi.
        st.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "acces_observe", .. } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let (code_bob, t_bob) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        let (code_dora, t_dora) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"dora"}"#).await;
        st.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        assert_eq!((code_bob, co1_json(&t_bob)), (200, co1_attendu(jeu.prive, "bob", json!("wiz"), json!(true), 1, 1)), "bob, inventaire refusé : {t_bob}");
        // dora : ni connue ni inconnue, et ce qu'elle tient sans compte non établi (même lecture refusée).
        assert_eq!(
            (code_dora, co1_json(&t_dora)),
            (200, co1_attendu_tenu(jeu.prive, "dora", json!("bob"), Value::Null, 1, 1, Value::Null)),
            "dora, inventaire refusé : {t_dora}"
        );
        assert_eq!(co1_texte(&st, &format!("SELECT owner FROM dashboard WHERE id={}", jeu.prive)), "dora", "le propriétaire est écrit");
        let detail = co1_texte(&st, "SELECT detail FROM ledger WHERE kind='config.dashboard.owner_change' ORDER BY id DESC LIMIT 1");
        assert_eq!(
            detail,
            format!(
                "tableau de bord #{} : propriétaire 'bob' -> 'dora' par adm (connaissance non établie) ; 1 requête(s) privée(s), 1 panneau(x) privé(s) ; ce que le nom tient sans compte non établi",
                jeu.prive
            ),
            "la trace dit « non établie »"
        );
        let champs = serde_json::from_str::<Value>(&co1_texte(&st, "SELECT fields FROM event WHERE source='plume-config' ORDER BY id DESC LIMIT 1")).expect("champs");
        assert_eq!((&champs["owner_known"], &champs["held_without_account"]), (&Value::Null, &Value::Null), "l'événement dit `null` deux fois : {champs}");
        // La lecture de la table des comptes refusée : un nom de l'inventaire reste connu.
        st.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "user", .. } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"erin"}"#).await;
        st.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        assert_eq!(
            (code, co1_json(&t)),
            (200, co1_attendu_tenu(jeu.prive, "erin", json!("dora"), json!(true), 1, 1, Value::Null)),
            "erin, comptes refusés : {t}"
        );
    }

    // -------------------------------------------------------------------------------------
    // (10) le cache d'un panneau ne dépend pas du lecteur
    // -------------------------------------------------------------------------------------

    #[tokio::test]
    async fn co1_cache_du_panneau_prive_sert_le_nouveau_proprietaire_et_plus_l_ancien() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("cache");
        let (de, a) = (CACHE_BUCKET_S * 10, CACHE_BUCKET_S * 20);
        let cle = env_range_key(None, &cache_range_key(de, a, now()));
        let empreinte = query_fingerprint("search | stats count", true);
        let charge = json!({ "columns": ["n"], "rows": [[4242]] }).to_string();
        panneau_avoue::cache_ecrire_dit(&st.db.lock(), jeu.p_prive, &cle, &empreinte, now(), &charge).expect("fixture : cache posé");
        let addr = router_serve(st.clone()).await;
        let chemin = format!("/api/panels/{}/data?from={de}&to={a}", jeu.p_prive);
        let (code, t) = co1_envoi(addr, "alice", "GET", &chemin, "").await;
        assert_eq!((code, co1_json(&t)["rows"].clone()), (200, json!([[4242]])), "contrôle : alice est servie du cache : {t}");
        let (code, t) = co1_envoi(addr, "bob", "GET", &chemin, "").await;
        assert_eq!((code, co1_json(&t)), (403, json!({ "error": "panneau inaccessible" })), "contrôle : bob ne l'est pas : {t}");

        let (code, t) = co1_poser(addr, "adm", jeu.prive, r#"{"owner":"bob"}"#).await;
        assert_eq!(code, 200, "{t}");
        let (code, t) = co1_envoi(addr, "alice", "GET", &chemin, "").await;
        assert_eq!((code, co1_json(&t)), (403, json!({ "error": "panneau inaccessible" })), "alice ne l'est plus, cache présent : {t}");
        let (code, t) = co1_envoi(addr, "bob", "GET", &chemin, "").await;
        assert_eq!((code, co1_json(&t)["rows"].clone()), (200, json!([[4242]])), "bob est servi du même cache : {t}");
        assert!(
            matches!(panneau_avoue::cache_lire_dit(&st.db.lock(), jeu.p_prive, &cle, &empreinte), panneau_avoue::LectureDeCache::Lue(p, _) if p == charge),
            "le cache est celui d'avant"
        );
    }

    // -------------------------------------------------------------------------------------
    // (11) multi-tenant : deux tenants réels, et le plan de contrôle
    // -------------------------------------------------------------------------------------

    /// L'appelant est l'administrateur du tenant A : un nom qui n'est que super-administrateur de la plateforme lui est
    /// INCONNU, comme tout fait hors de son tenant (le super-administrateur appelant est joué en (16)).
    ///
    /// MUTATIONS : `CO1_K_PLAN`, `CO1_K_PLAN_TENANT`, `CO1_K_ERR_INCONNU`, `CO1B_SUPER_REMIS`.
    #[tokio::test]
    async fn co1_multi_tenant_seul_le_tenant_de_l_appelant_et_connaissance_par_le_plan() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        const A: &str = "co1-a";
        const B: &str = "co1-b";
        let (st, _dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "co1-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for (t, admin) in [(A, "co1-x"), (B, "co1-y")] {
            let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(super_admin.clone()), Json(json!({ "id": t, "name": t, "admin": admin }))).await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }
        let plan = st.tenants.control.as_ref().expect("fixture : plan de contrôle");
        plan.conn
            .lock()
            .execute("INSERT INTO platform_user(id,name,hash,is_superadmin,created) VALUES('pu_co1_sa','co1-sa',NULL,1,0)", [])
            .expect("fixture : super-administrateur");
        let base = |t: &str| match st.tenants.handle_ouverte_lu(t) {
            Ok(OuvertureDuTenant::Servie(h)) => h,
            _ => panic!("fixture : base du tenant {t}"),
        };
        for t in [A, B] {
            base(t).lock().execute("INSERT INTO dashboard(id,name,created,owner,visibility) VALUES(70707,'privé',1000,'alice','private')", []).expect("fixture : tableau");
        }
        let lire = |t: &str, sql: &str| -> String { base(t).lock().query_row(sql, [], |r| r.get(0)).unwrap_or_else(|e| panic!("relecture {t} : {e}")) };
        assert_eq!(lire(A, "SELECT COUNT(*)||'' FROM user WHERE name IN ('co1-x','co1-y','co1-sa')"), "0", "fixture : aucun compte local dans A");
        let addr = co1_route_seule(st.clone(), co1_identite("co1-tadm", "admin", A)).await;
        // (nom, connu) : droit sur A, droit sur B seulement, super-administrateur seulement.
        let cas = [("co1-x", json!(true)), ("co1-y", json!(false)), ("co1-sa", json!(false))];
        let mut precedent = "alice".to_string();
        for (nom, connu) in &cas {
            let (code, t) = co1_poser_seul(addr, 70707, &format!(r#"{{"owner":"{nom}"}}"#)).await;
            assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu_sous_plan(70707, nom, json!(precedent), connu.clone(), 0, 0, co1_tenu(false))), "{nom} dans A : {t}");
            precedent = nom.to_string();
        }
        // La lecture du plan de contrôle refusée : un nom qui n'est connu de rien d'autre n'est pas établi.
        plan.conn.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "platform_user", .. } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let (code, t) = co1_poser_seul(addr, 70707, r#"{"owner":"co1-x"}"#).await;
        plan.conn.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu_sous_plan(70707, "co1-x", json!("co1-sa"), Value::Null, 0, 0, co1_tenu(false))), "plan refusé : {t}");
        // Seul A est touché.
        assert_eq!(lire(A, "SELECT owner FROM dashboard WHERE id=70707"), "co1-x", "A : écrit");
        assert_eq!(lire(B, "SELECT owner FROM dashboard WHERE id=70707"), "alice", "B : intact");
        assert_eq!(lire(A, "SELECT COUNT(*)||'' FROM ledger WHERE kind='config.dashboard.owner_change'"), "4", "A : quatre traces");
        assert_eq!(lire(B, "SELECT COUNT(*)||'' FROM ledger WHERE kind='config.dashboard.owner_change'"), "0", "B : aucune trace");
    }

    // -------------------------------------------------------------------------------------
    // (12) l'écriture du propriétaire refusée ou sans effet
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_UPD_AVALE` (le résultat de l'écriture ignoré).
    #[tokio::test]
    async fn co1_ecriture_du_proprietaire_refusee_ou_sans_effet_n_ecrit_rien() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        // RAISE(IGNORE) : l'écriture « réussit » sans toucher de ligne ; RAISE(ABORT) : elle est refusée.
        let declencheurs = [
            "CREATE TRIGGER co1_sans_effet BEFORE UPDATE OF owner ON dashboard BEGIN SELECT RAISE(IGNORE); END;",
            "CREATE TRIGGER co1_refus_ecriture BEFORE UPDATE OF owner ON dashboard BEGIN SELECT RAISE(ABORT,'co1 écriture refusée'); END;",
        ];
        for (i, declencheur) in declencheurs.iter().enumerate() {
            let (st, _p, jeu) = co1_etat(&format!("ecriture-{i}"));
            co1_ecrire(&st, declencheur);
            let addr = router_serve(st.clone()).await;
            let avant = co1_empreinte(&st);
            let (code, t) = co1_poser(addr, "adm", jeu.prive, r#"{"owner":"bob"}"#).await;
            co1_juger_503(&format!("déclencheur {i}"), code, &t, CO1_INCHANGE);
            assert_eq!(co1_empreinte(&st), avant, "déclencheur {i} : le propriétaire est celui d'avant");
            assert_eq!(co1_traces(&st), (0, 0), "déclencheur {i} : aucune trace");
            assert!(st.db.lock().is_autocommit(), "déclencheur {i} : la transaction est fermée");
            // L'ancien propriétaire lit toujours, bob jamais.
            let (code, t) = co1_envoi(addr, "bob", "GET", &format!("/api/dashboard/{}", jeu.prive), "").await;
            assert_eq!(code, 404, "déclencheur {i} : bob ne lit pas le tableau : {t}");
        }
    }

    // -------------------------------------------------------------------------------------
    // (13) l'inventaire des accès fait connaître un nom sous toute méthode
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_K_ACCES_SSO` (l'inventaire lu sous la seule méthode `sso`).
    #[tokio::test]
    async fn co1_nom_vu_par_l_inventaire_sous_une_autre_methode_que_le_sso_est_connu() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("methode");
        // gus : un compte local supprimé, vu par mot de passe ; tom : vu par jeton de session ; aucun n'a de compte.
        co1_ecrire(
            &st,
            "INSERT INTO acces_observe(nom,provenance,role_effectif,origine_du_role,methode,premiere_vue,derniere_vue) VALUES\
             ('gus','compte local','editor','table des comptes','basic',1000,1000),\
             ('tom','compte local','viewer','table des comptes','session',1000,1000);",
        );
        assert_eq!(co1_compte(&st, "SELECT COUNT(*) FROM user WHERE name IN ('gus','tom')"), 0, "fixture : aucun compte");
        let addr = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        let mut precedent = "alice";
        for nom in ["gus", "tom"] {
            let (code, t) = co1_poser_seul(addr, jeu.prive, &format!(r#"{{"owner":"{nom}"}}"#)).await;
            // Connu, et jamais présenté par l'annuaire : sa création locale et sa fédération sont refusées.
            assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu(jeu.prive, nom, json!(precedent), json!(true), 1, 1, co1_tenu(false))), "{nom} : {t}");
            precedent = nom;
        }
        let champs = serde_json::from_str::<Value>(&co1_texte(&st, "SELECT fields FROM event WHERE source='plume-config' ORDER BY id DESC LIMIT 1")).expect("champs");
        assert_eq!(champs["owner_known"], json!(true), "l'événement dit connu : {champs}");
    }

    // -------------------------------------------------------------------------------------
    // (14) tout nom qu'une identité peut porter se pose ; les autres non
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_FORME_ANCIENNE` (la forme d'un nom de compte exigée), `CO1_FORME_TOUT` (aucune forme),
    /// `CO1_HORS_FORME_CONNU_REFUSE` (un nom connu hors forme refusé), `CO1_NON_JUGE_400` (connaissance non lue dite
    /// « invalide »).
    #[tokio::test]
    async fn co1_nom_sso_de_forme_courriel_restitue_et_nom_connu_hors_forme_admis() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("forme");
        // Le tableau d'une identité SSO de forme courriel : `dash_create` y écrit le nom de l'appelant tel quel.
        co1_ecrire(
            &st,
            &format!(
                "UPDATE dashboard SET owner='eve@corp.example' WHERE id={};\
                 INSERT INTO acces_observe(nom,provenance,role_effectif,origine_du_role,methode,premiere_vue,derniere_vue) VALUES('eve@corp.example','annuaire externe','editor','groupes de l''annuaire','sso',1000,1000);\
                 INSERT INTO user(name,hash,role) VALUES('zoé','x','editor');",
                jeu.prive
            ),
        );
        let addr = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        // Retiré, puis rendu.
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"bob"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(jeu.prive, "bob", json!("eve@corp.example"), json!(true), 1, 1)), "retiré à eve : {t}");
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"eve@corp.example"}"#).await;
        assert_eq!(
            (code, co1_json(&t)),
            (200, co1_attendu_tenu(jeu.prive, "eve@corp.example", json!("bob"), json!(true), 1, 1, co1_tenu(true))),
            "rendu à eve : {t}"
        );
        assert_eq!(co1_texte(&st, &format!("SELECT owner FROM dashboard WHERE id={}", jeu.prive)), "eve@corp.example", "écrit");
        // Une identité de forme courriel jamais vue : admise, dite inconnue.
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"new.person@corp.example"}"#).await;
        assert_eq!(
            (code, co1_json(&t)),
            (200, co1_attendu_tenu(jeu.prive, "new.person@corp.example", json!("eve@corp.example"), json!(false), 1, 1, co1_tenu(false))),
            "jamais vue : {t}"
        );
        // Hors de la forme d'un en-tête : un nom de compte est admis, un nom inconnu refusé.
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"zoé"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(jeu.prive, "zoé", json!("new.person@corp.example"), json!(true), 1, 1)), "zoé, compte : {t}");
        let avant = co1_empreinte(&st);
        let traces = co1_traces(&st);
        for corps in [r#"{"owner":"zoë"}"#, r#"{"owner":"z\u0007o"}"#] {
            let (code, t) = co1_poser_seul(addr, jeu.prive, corps).await;
            assert_eq!((code, co1_json(&t)), (400, json!({ "error": CO1_INVALIDE })), "{corps} : inconnu hors forme : {t}");
        }
        // La connaissance non lue : ni admis ni « invalide ».
        st.db.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "user", .. } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"zoë"}"#).await;
        st.db.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        co1_juger_503("connaissance non lue", code, &t, CO1_NOM_NON_JUGE);
        assert_eq!((co1_empreinte(&st), co1_traces(&st)), (avant, traces), "rien n'est écrit ni tracé");
    }

    // -------------------------------------------------------------------------------------
    // (15) un nom sans compte posé propriétaire : la réponse et l'audit disent ce qu'il bloque
    // -------------------------------------------------------------------------------------

    /// MUTATIONS : `CO1_TENUE_FAUX` (rien de tenu dit), `CO1_TENUE_AVANT` (lu avant l'écriture), `CO1_TENUE_ERR_FAUX`
    /// (lecture manquée dite « rien de tenu », vue en (9)).
    #[tokio::test]
    async fn co1_nom_sans_compte_pose_proprietaire_dit_la_creation_et_la_federation_refusees() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("tenu");
        let addr = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        assert_eq!(
            crate::handlers::users_lookups::ce_que_le_nom_tient_sans_compte(&st.db.lock(), "zed").expect("lecture"),
            None,
            "contrôle : avant, zed ne tient rien, son compte local se crée"
        );
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"zed"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu(jeu.prive, "zed", json!("alice"), json!(false), 1, 1, co1_tenu(false))), "zed : {t}");
        // Ce que la réponse dit est ce que la création d'un compte local et la fédération liront.
        assert_eq!(
            crate::handlers::users_lookups::ce_que_le_nom_tient_sans_compte(&st.db.lock(), "zed").expect("lecture"),
            Some(co1_tenu(false)),
            "après : la création du compte local de zed est refusée"
        );
        let detail = co1_texte(&st, "SELECT detail FROM ledger WHERE kind='config.dashboard.owner_change'");
        assert_eq!(
            detail,
            format!(
                "tableau de bord #{} : propriétaire 'alice' -> 'zed' par adm (inconnu du démon) ; 1 requête(s) privée(s), 1 panneau(x) privé(s) ; nom sans compte, jamais présenté par l'annuaire : création d'un compte local de ce nom et fédération refusées",
                jeu.prive
            ),
            "le maillon du registre"
        );
        let (message, champs) = (
            co1_texte(&st, "SELECT message FROM event WHERE source='plume-config'"),
            serde_json::from_str::<Value>(&co1_texte(&st, "SELECT fields FROM event WHERE source='plume-config'")).expect("champs"),
        );
        assert_eq!(
            message,
            format!(
                "propriétaire du tableau de bord #{} modifié ('alice' -> 'zed', inconnu du démon) par adm ; nom sans compte, jamais présenté par l'annuaire : création d'un compte local de ce nom et fédération refusées",
                jeu.prive
            ),
            "l'événement"
        );
        assert_eq!(champs["held_without_account"], co1_tenu(false), "les champs de l'événement : {champs}");
        // Rendu à alice, qui a un compte : rien de tenu, et zed ne tient plus rien.
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"alice"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(jeu.prive, "alice", json!("zed"), json!(true), 1, 1)), "alice : {t}");
        assert_eq!(crate::handlers::users_lookups::ce_que_le_nom_tient_sans_compte(&st.db.lock(), "zed").expect("lecture"), None, "zed libéré");
        // Vu par l'annuaire : la fédération reste sa voie, la réponse le dit par `vu_par_l_annuaire`.
        co1_ecrire(&st, "INSERT INTO acces_observe(nom,provenance,role_effectif,origine_du_role,methode,premiere_vue,derniere_vue) VALUES('yan','annuaire externe','viewer','groupes de l''annuaire','sso',1000,1000);");
        let (code, t) = co1_poser_seul(addr, jeu.prive, r#"{"owner":"yan"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu(jeu.prive, "yan", json!("alice"), json!(true), 1, 1, co1_tenu(true))), "yan : {t}");
        let detail = co1_texte(&st, "SELECT detail FROM ledger WHERE kind='config.dashboard.owner_change' ORDER BY id DESC LIMIT 1");
        assert!(
            detail.ends_with(" ; nom sans compte, déjà présenté par l'annuaire : création d'un compte local de ce nom refusée"),
            "le maillon : {detail}"
        );
    }

    // -------------------------------------------------------------------------------------
    // (16) multi-tenant : l'administrateur d'un tenant n'apprend aucun fait hors de son tenant
    // -------------------------------------------------------------------------------------

    /// Le tableau `70707` du tenant `t` rendu à alice, puis `nom` posé par la route montée en `addr` : la réponse
    /// ENTIÈRE (statut, en-têtes sans la date, corps) et la trace écrite par ce geste (maillons du registre, événements
    /// `plume-config` : sévérité, message, champs), ou rien quand il n'en écrit pas.
    async fn co1_reponse_et_trace(st: &AppState, t: &str, addr: std::net::SocketAddr, nom: &str) -> (String, String) {
        let base = match st.tenants.handle_ouverte_lu(t) {
            Ok(OuvertureDuTenant::Servie(h)) => h,
            _ => panic!("fixture : base du tenant {t}"),
        };
        let (registre, evenements): (i64, i64) = {
            let c = base.lock();
            c.execute("UPDATE dashboard SET owner='alice' WHERE id=70707", []).expect("fixture : rendu à alice");
            c.query_row("SELECT (SELECT COALESCE(MAX(id),0) FROM ledger), (SELECT COALESCE(MAX(id),0) FROM event)", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .expect("fixture : repères")
        };
        let (_, reponse) = co1_poser_seul(addr, 70707, &json!({ "owner": nom }).to_string()).await;
        let trace: String = base
            .lock()
            .query_row(
                "SELECT COALESCE((SELECT group_concat(kind||'|'||detail, ';') FROM ledger WHERE id>?1),'') || ' # ' || \
                 COALESCE((SELECT group_concat(severity||'|'||message||'|'||fields, ';') FROM event WHERE id>?2 AND source='plume-config'),'')",
                params![registre, evenements],
                |r| r.get(0),
            )
            .expect("relecture de la trace");
        (co1_sans_date(&reponse), trace)
    }

    /// LA MESURE : un administrateur du tenant A (non super-administrateur) pose, sur un tableau de A, un nom qui n'est que
    /// super-administrateur de la plateforme, un nom tenu hors de la table (administrateur de configuration, administrateur
    /// de l'assistant), un nom qui n'a de compte et d'accès observé que dans B, un nom qui n'a de compte que dans la base
    /// `default` ; chacun reçoit, à l'octet (statut, en-têtes
    /// sans date, corps, trace), ce que reçoit un nom inconnu partout de même longueur et de même forme, le nom substitué.
    /// Hors de la forme d'un en-tête, le 400 est le même. Un super-administrateur appelant, lui, garde la lecture du plan
    /// de contrôle et des noms hors de la table.
    ///
    /// MUTATIONS : `CO1B_SUPER_REMIS` (disjonction du super-administrateur remise pour l'administrateur d'un tenant),
    /// `CO1B_HORS_TABLE_REMIS` (noms hors de la table remis pour lui), `CO1B_AUTRE_TENANT` (les lectures de connaissance
    /// faites sur la base `default`), `CO1B_PLAN_SANS_TENANT` (le droit lu sur n'importe quel tenant), `CO1B_TOUJOURS_TENANT`
    /// (le super-administrateur appelant réduit à son tenant), `CO1B_LECTURE_JETEE` (le drapeau du super-administrateur lu
    /// puis jeté pour l'administrateur du tenant), `CO1B_NON_JUGE_ADMIS`, `CO1B_NON_JUGE_400`.
    #[tokio::test]
    async fn co1_administrateur_de_tenant_n_apprend_aucun_fait_hors_de_son_tenant() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        const A: &str = "co1b-a";
        const B: &str = "co1b-b";
        let (mut st, _dir) = mk_mode1_state();
        // Hors de la table : l'administrateur de configuration (nom hors de la forme d'un en-tête : sa forme n'est pas
        // imposée) et celui de l'assistant.
        st.user = Arc::new("co1-röot".to_string());
        st.pass_hash = Arc::new(hash_pw(CO1_MDP).expect("fixture : empreinte"));
        *st.admin.lock() = Some(("co1-wiz".to_string(), hash_pw(CO1_MDP).expect("fixture : empreinte")));
        let super_admin = AuthUser { name: "co1-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        for (t, admin) in [(A, "co1-x"), (B, "co1-y")] {
            let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(super_admin.clone()), Json(json!({ "id": t, "name": t, "admin": admin }))).await;
            assert_eq!(r.status().as_u16(), 201, "fixture : tenant {t} créé");
        }
        {
            let plan = st.tenants.control.as_ref().expect("fixture : plan de contrôle");
            let c = plan.conn.lock();
            for (id, nom) in [("pu_co1_sa", "co1-sa"), ("pu_co1_sa2", "co1-sä")] {
                c.execute("INSERT INTO platform_user(id,name,hash,is_superadmin,created) VALUES(?1,?2,NULL,1,0)", params![id, nom]).expect("fixture : super-administrateur");
            }
        }
        let base = |t: &str| match st.tenants.handle_ouverte_lu(t) {
            Ok(OuvertureDuTenant::Servie(h)) => h,
            _ => panic!("fixture : base du tenant {t}"),
        };
        base(A).lock().execute("INSERT INTO dashboard(id,name,created,owner,visibility) VALUES(70707,'privé',1000,'alice','private')", []).expect("fixture : tableau de A");
        {
            let b = base(B);
            let c = b.lock();
            c.execute("INSERT INTO dashboard(id,name,created,owner,visibility) VALUES(70707,'privé',1000,'alice','private')", []).expect("fixture : tableau de B");
            for nom in ["co1-bob", "co1-bö"] {
                c.execute("INSERT INTO user(name,hash,role) VALUES(?1,'x','editor')", params![nom]).expect("fixture : compte de B");
                c.execute(
                    "INSERT INTO acces_observe(nom,provenance,role_effectif,origine_du_role,methode,premiere_vue,derniere_vue) VALUES(?1,'compte local','editor','table des comptes','basic',1000,1000)",
                    params![nom],
                )
                .expect("fixture : accès observé dans B");
            }
        }
        // Le même fait, la base `default` : un nom qui y a un compte n'est pas connu de A.
        st.db.lock().execute("INSERT INTO user(name,hash,role) VALUES('co1-dfl','x','editor')", []).expect("fixture : compte de default");
        // (nom, son jumeau inconnu partout, de même longueur et de même forme)
        let paires = [
            ("co1-sa", "co1-zz"),    // super-administrateur seulement
            ("co1-wiz", "co1-zzz"),  // administrateur de l'assistant
            ("co1-röot", "co1-rüot"), // administrateur de configuration, hors de la forme d'un en-tête
            ("co1-sä", "co1-sü"),    // super-administrateur seulement, hors de la forme d'un en-tête
            ("co1-bob", "co1-zzz"),  // compte et accès observé dans B seulement
            ("co1-bö", "co1-sü"),    // compte et accès observé dans B seulement, hors de la forme d'un en-tête
            ("co1-dfl", "co1-zzz"),  // compte dans la base `default` seulement
        ];
        {
            let a = base(A);
            let c = a.lock();
            let inconnus: i64 = c
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM user WHERE name IN ('co1-sa','co1-wiz','co1-röot','co1-sä','co1-bob','co1-bö','co1-dfl','co1-zz','co1-zzz','co1-rüot','co1-sü')) \
                     + (SELECT COUNT(*) FROM acces_observe WHERE nom IN ('co1-sa','co1-wiz','co1-röot','co1-sä','co1-bob','co1-bö','co1-dfl','co1-zz','co1-zzz','co1-rüot','co1-sü'))",
                    [],
                    |r| r.get(0),
                )
                .expect("fixture : relecture de A");
            assert_eq!(inconnus, 0, "fixture : aucun de ces noms n'a de compte ni d'accès observé dans A");
        }
        let tadm = co1_route_seule(st.clone(), co1_identite("co1-tadm", "admin", A)).await;
        let mut ecarts = Vec::new();
        for (nom, jumeau) in paires {
            assert_eq!(nom.len(), jumeau.len(), "fixture : {nom} et {jumeau} de même longueur");
            let (reponse, trace) = co1_reponse_et_trace(&st, A, tadm, nom).await;
            let (reponse_j, trace_j) = co1_reponse_et_trace(&st, A, tadm, jumeau).await;
            if (reponse.as_str(), trace.as_str()) != (reponse_j.replace(jumeau, nom).as_str(), trace_j.replace(jumeau, nom).as_str()) {
                ecarts.push(format!("{nom} :\n  {reponse}\n  {trace}\n contre {jumeau} :\n  {reponse_j}\n  {trace_j}"));
            }
        }
        assert!(ecarts.is_empty(), "l'administrateur du tenant A apprend un fait hors de A :\n{}", ecarts.join("\n"));
        // La forme d'un en-tête : le jumeau inconnu est admis (et dit inconnu), hors forme il est refusé.
        let (reponse, _) = co1_reponse_et_trace(&st, A, tadm, "co1-zz").await;
        assert_eq!(co1_json(&reponse), co1_attendu_tenu_sous_plan(70707, "co1-zz", json!("alice"), json!(false), 0, 0, co1_tenu(false)), "co1-zz : {reponse}");
        let (reponse, trace) = co1_reponse_et_trace(&st, A, tadm, "co1-sü").await;
        assert_eq!((reponse.split(' ').nth(1), co1_json(&reponse), trace.as_str()), (Some("400"), json!({ "error": CO1_INVALIDE }), " # "), "co1-sü : {reponse}");
        // Contrôle positif : un droit sur A fait connaître le nom à l'administrateur de A.
        let (reponse, _) = co1_reponse_et_trace(&st, A, tadm, "co1-x").await;
        assert_eq!(co1_json(&reponse)["owner_known"], json!(true), "co1-x, droit sur A : {reponse}");

        // Un super-administrateur appelant, dans A : la lecture du plan de contrôle et des noms hors de la table.
        let sa = co1_route_seule(st.clone(), AuthUser { tenant: A.into(), ..super_admin.clone() }).await;
        for (nom, connu) in [("co1-sa", json!(true)), ("co1-wiz", json!(true)), ("co1-röot", json!(true)), ("co1-sä", json!(true)), ("co1-bob", json!(false)), ("co1-dfl", json!(false))] {
            let (reponse, _) = co1_reponse_et_trace(&st, A, sa, nom).await;
            let v = co1_json(&reponse);
            assert_eq!((v["owner"].as_str(), &v["owner_known"]), (Some(nom), &connu), "super-administrateur, {nom} : {reponse}");
        }

        // Le drapeau du super-administrateur n'est pas LU pour l'administrateur de A (aucune lecture jetée) ; il l'est pour
        // le super-administrateur appelant. L'autorisateur du plan de contrôle compte chaque lecture de la colonne.
        static LECTURES_DU_DRAPEAU: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let plan = st.tenants.control.as_ref().expect("fixture : plan de contrôle");
        plan.conn.lock().authorizer(Some(|ctx: AuthContext<'_>| {
            if let AuthAction::Read { table_name: "platform_user", column_name: "is_superadmin" } = ctx.action {
                LECTURES_DU_DRAPEAU.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            Authorization::Allow
        }));
        let (reponse, _) = co1_reponse_et_trace(&st, A, tadm, "co1-sa").await;
        let par_l_administrateur_du_tenant = LECTURES_DU_DRAPEAU.load(std::sync::atomic::Ordering::SeqCst);
        let (reponse_sa, _) = co1_reponse_et_trace(&st, A, sa, "co1-sa").await;
        let par_le_super_administrateur = LECTURES_DU_DRAPEAU.load(std::sync::atomic::Ordering::SeqCst) - par_l_administrateur_du_tenant;
        plan.conn.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        assert_eq!((co1_json(&reponse)["owner_known"].clone(), co1_json(&reponse_sa)["owner_known"].clone()), (json!(false), json!(true)), "{reponse}\n{reponse_sa}");
        assert_eq!(par_l_administrateur_du_tenant, 0, "le drapeau du super-administrateur lu pour l'administrateur du tenant");
        assert!(par_le_super_administrateur > 0, "contrôle : le drapeau est lu pour le super-administrateur appelant");

        // Le droit sur le tenant SERT à l'administrateur de A : sa lecture refusée reste « non établie » — `null` pour un nom
        // de la forme d'un en-tête, 503 nommé hors de cette forme —, la même pour un super-administrateur et un inconnu.
        plan.conn.lock().authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { table_name: "grant", .. } => Authorization::Deny,
            _ => Authorization::Allow,
        }));
        let lus: Vec<(String, String)> = {
            let mut lus = Vec::new();
            for nom in ["co1-sa", "co1-zz", "co1-sä", "co1-sü"] {
                lus.push(co1_reponse_et_trace(&st, A, tadm, nom).await);
            }
            lus
        };
        plan.conn.lock().authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        assert_eq!(co1_json(&lus[0].0), co1_attendu_tenu_sous_plan(70707, "co1-sa", json!("alice"), Value::Null, 0, 0, co1_tenu(false)), "co1-sa, droit non lu : {}", lus[0].0);
        assert_eq!((lus[0].0.as_str(), lus[0].1.as_str()), (lus[1].0.replace("co1-zz", "co1-sa").as_str(), lus[1].1.replace("co1-zz", "co1-sa").as_str()), "droit non lu : co1-sa comme co1-zz");
        for (nom, (reponse, trace)) in [("co1-sä", &lus[2]), ("co1-sü", &lus[3])] {
            assert_eq!(trace.as_str(), " # ", "{nom}, droit non lu : rien de tracé");
            co1_juger_503(&format!("{nom}, droit non lu"), reponse.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0), reponse, CO1_NOM_NON_JUGE);
        }
    }

    // -------------------------------------------------------------------------------------
    // (17) multi-tenant dégradé (aucun plan de contrôle) : l'étendue suit le mode, pas le plan
    // -------------------------------------------------------------------------------------

    /// `multi_tenant` vrai et aucun plan de contrôle (le mode dégradé de `server/mod.rs`, toute base de tenant est `st.db`) :
    /// l'administrateur d'un tenant n'apprend pas plus qu'en plan ouvert que `root` (configuration) ou `wiz` (assistant)
    /// sont administrateurs de l'installation ; un super-administrateur appelant, si. En mode 0, `root` et `wiz` sont dits
    /// connus par (9).
    ///
    /// MUTATIONS : `CO1B_ETENDUE_PAR_LE_PLAN` (étendue jugée sur la présence du plan de contrôle), `CO1B_HORS_TABLE_REMIS`.
    #[tokio::test]
    async fn co1_mode_degrade_l_administrateur_de_tenant_n_apprend_pas_l_administrateur_de_l_installation() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (mut st, _p, jeu) = co1_etat("degrade");
        st.multi_tenant = true;
        assert!(st.tenants.control.is_none(), "fixture : aucun plan de contrôle");
        *st.admin.lock() = Some(("wiz".to_string(), hash_pw(CO1_MDP).expect("fixture : empreinte")));
        assert_eq!(co1_compte(&st, "SELECT COUNT(*) FROM user WHERE name IN ('root','wiz','zed','zzzz')"), 0, "fixture : aucun de ces noms n'a de compte");
        let tadm = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        let mut precedent = "alice";
        for nom in ["root", "wiz", "zzzz"] {
            let (code, t) = co1_poser_seul(tadm, jeu.prive, &json!({ "owner": nom }).to_string()).await;
            assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu(jeu.prive, nom, json!(precedent), json!(false), 1, 1, co1_tenu(false))), "administrateur de tenant, {nom} : {t}");
            precedent = nom;
        }
        let sa = co1_route_seule(st.clone(), AuthUser { is_superadmin: true, ..co1_identite("adm", "admin", "default") }).await;
        for nom in ["root", "wiz"] {
            let (code, t) = co1_poser_seul(sa, jeu.prive, &json!({ "owner": nom }).to_string()).await;
            assert_eq!((code, co1_json(&t)), (200, co1_attendu_tenu(jeu.prive, nom, json!(precedent), json!(true), 1, 1, co1_tenu(false))), "super-administrateur, {nom} : {t}");
            precedent = nom;
        }
    }

    // -------------------------------------------------------------------------------------
    // (18) un tableau SEMÉ : propriétaire NULL
    // -------------------------------------------------------------------------------------

    /// Un tableau posé par les migrations n'a pas de propriétaire (`INSERT INTO dashboard(name)`, colonne NULL) : l'ancien
    /// est servi et tracé tel que les autres routes le lisent (`''`), sans la cause d'un type inattendu ; repris ensuite, le
    /// même tableau sert son propriétaire écrit.
    ///
    /// MUTATIONS : `CO1B_NULL_INATTENDU` (un propriétaire NULL lu comme une valeur d'un type inattendu).
    #[tokio::test]
    async fn co1_tableau_seme_sans_proprietaire_ancien_vide_sans_cause_puis_repris() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, _jeu) = co1_etat("seme");
        co1_ecrire(&st, "INSERT INTO dashboard(name,created) VALUES('semé',1000);");
        let id = co1_compte(&st, "SELECT MAX(id) FROM dashboard");
        assert_eq!(co1_texte(&st, &format!("SELECT typeof(owner) FROM dashboard WHERE id={id}")), "null", "fixture : propriétaire NULL");
        let addr = router_serve(st.clone()).await;
        let (code, t) = co1_poser(addr, "adm", id, r#"{"owner":"bob"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(id, "bob", json!(""), json!(true), 0, 0)), "semé -> bob, corps entier : {t}");
        assert_eq!(
            co1_texte(&st, "SELECT detail FROM ledger WHERE kind='config.dashboard.owner_change'"),
            format!("tableau de bord #{id} : propriétaire '' -> 'bob' par adm (connu du démon) ; 0 requête(s) privée(s), 0 panneau(x) privé(s)"),
            "le maillon"
        );
        let champs = serde_json::from_str::<Value>(&co1_texte(&st, "SELECT fields FROM event WHERE source='plume-config'")).expect("champs");
        assert_eq!(champs["from"], json!(""), "`from` : {champs}");
        assert_eq!(co1_texte(&st, &format!("SELECT typeof(owner)||':'||owner FROM dashboard WHERE id={id}")), "text:bob", "écrit en texte");
        // Repris : bob le lit, puis il est rendu à alice, l'ancien étant bob.
        let (code, t) = co1_envoi(addr, "bob", "GET", &format!("/api/dashboard/{id}"), "").await;
        assert_eq!((code, co1_json(&t)["owner"].as_str()), (200, Some("bob")), "bob lit le tableau repris : {t}");
        let (code, t) = co1_poser(addr, "adm", id, r#"{"owner":"alice"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(id, "alice", json!("bob"), json!(true), 0, 0)), "bob -> alice : {t}");
    }

    // -------------------------------------------------------------------------------------
    // (19) les deux comptes servis diffèrent
    // -------------------------------------------------------------------------------------

    /// Trois panneaux privés, dont un à requête privée, et un panneau commun à requête privée : `private_panels` vaut 3,
    /// `private_query_panels` 2, dans la réponse, le maillon et l'événement.
    ///
    /// MUTATIONS : `CO1B_COMPTES_ECHANGES` (les deux colonnes du compte échangées).
    #[tokio::test]
    async fn co1_comptes_des_panneaux_prives_et_des_requetes_privees_distincts() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, _jeu) = co1_etat("comptes");
        co1_ecrire(&st, "INSERT INTO dashboard(name,created,owner,visibility) VALUES('asymétrique',1000,'alice','private');");
        let id = co1_compte(&st, "SELECT MAX(id) FROM dashboard");
        for (vis, qp) in [("private", 0), ("private", 0), ("private", 1), ("shared", 1), ("shared", 0)] {
            st.db
                .lock()
                .execute(
                    "INSERT INTO panel(dashboard_id,title,query,is_soql,viz,visibility,query_private,position) VALUES(?1,'p','search | stats count',1,'table',?2,?3,0)",
                    params![id, vis, qp],
                )
                .expect("fixture : panneau");
        }
        let addr = router_serve(st.clone()).await;
        let (code, t) = co1_poser(addr, "adm", id, r#"{"owner":"bob"}"#).await;
        assert_eq!((code, co1_json(&t)), (200, co1_attendu(id, "bob", json!("alice"), json!(true), 2, 3)), "corps entier : {t}");
        assert_eq!(
            co1_texte(&st, "SELECT detail FROM ledger WHERE kind='config.dashboard.owner_change'"),
            format!("tableau de bord #{id} : propriétaire 'alice' -> 'bob' par adm (connu du démon) ; 2 requête(s) privée(s), 3 panneau(x) privé(s)"),
            "le maillon"
        );
        let champs = serde_json::from_str::<Value>(&co1_texte(&st, "SELECT fields FROM event WHERE source='plume-config'")).expect("champs");
        assert_eq!((&champs["private_query_panels"], &champs["private_panels"]), (&json!(2), &json!(3)), "l'événement : {champs}");
    }

    // -------------------------------------------------------------------------------------
    // (20) le nom qu'un en-tête du SSO présente en HTTP/2 garde ses blancs en tête et en fin
    // -------------------------------------------------------------------------------------

    fn co1_entier_hpack(sortie: &mut Vec<u8>, premier: u8, prefixe: u8, mut n: usize) {
        let max = (1usize << prefixe) - 1;
        if n < max {
            sortie.push(premier | n as u8);
            return;
        }
        sortie.push(premier | max as u8);
        n -= max;
        while n >= 128 {
            sortie.push((n % 128 + 128) as u8);
            n /= 128;
        }
        sortie.push(n as u8);
    }

    /// Un champ HPACK littéral sans indexation, nom et valeur sans Huffman : la valeur part octet pour octet.
    fn co1_litteral_hpack(sortie: &mut Vec<u8>, nom: &str, valeur: &str) {
        sortie.push(0x00);
        co1_entier_hpack(sortie, 0, 7, nom.len());
        sortie.extend_from_slice(nom.as_bytes());
        co1_entier_hpack(sortie, 0, 7, valeur.len());
        sortie.extend_from_slice(valeur.as_bytes());
    }

    fn co1_trame_h2(type_: u8, drapeaux: u8, flux: u32, charge: &[u8]) -> Vec<u8> {
        let l = charge.len();
        let mut t = vec![(l >> 16) as u8, (l >> 8) as u8, l as u8, type_, drapeaux];
        t.extend_from_slice(&flux.to_be_bytes());
        t.extend_from_slice(charge);
        t
    }

    /// Un `GET` en HTTP/2 en clair, connaissance préalable (h2c), sur le routeur réel : rend le premier octet du bloc
    /// d'en-têtes de la réponse (`0x88` : `:status 200` indexé) et le corps.
    async fn co1_h2c_get(addr: std::net::SocketAddr, chemin: &str, entetes: &[(&str, &str)]) -> (Option<u8>, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut bloc = Vec::new();
        for (k, v) in [(":method", "GET"), (":scheme", "http"), (":path", chemin), (":authority", "127.0.0.1")].iter().chain(entetes.iter()) {
            co1_litteral_hpack(&mut bloc, k, v);
        }
        let mut envoi = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        envoi.extend(co1_trame_h2(0x4, 0, 0, &[]));
        envoi.extend(co1_trame_h2(0x1, 0x5, 1, &bloc));
        let echange = async {
            let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
            s.write_all(&envoi).await.ok()?;
            let (mut brut, mut buf, mut statut, mut corps) = (Vec::<u8>::new(), [0u8; 4096], None, Vec::new());
            loop {
                while brut.len() >= 9 {
                    let l = ((brut[0] as usize) << 16) | ((brut[1] as usize) << 8) | brut[2] as usize;
                    if brut.len() < 9 + l {
                        break;
                    }
                    let (type_, drapeaux) = (brut[3], brut[4]);
                    let flux = u32::from_be_bytes([brut[5], brut[6], brut[7], brut[8]]) & 0x7fff_ffff;
                    let charge = brut[9..9 + l].to_vec();
                    brut.drain(..9 + l);
                    match type_ {
                        0x4 if drapeaux & 1 == 0 => s.write_all(&co1_trame_h2(0x4, 1, 0, &[])).await.ok()?,
                        0x1 | 0x0 if flux == 1 => {
                            if type_ == 0x1 {
                                statut = charge.first().copied();
                            } else {
                                corps.extend_from_slice(&charge);
                            }
                            if drapeaux & 1 == 1 {
                                return Some((statut, String::from_utf8_lossy(&corps).into_owned()));
                            }
                        }
                        0x7 | 0x3 => return Some((statut, format!("GOAWAY/RST {charge:?}"))),
                        _ => {}
                    }
                }
                match s.read(&mut buf).await.ok()? {
                    0 => return Some((statut, String::from_utf8_lossy(&corps).into_owned())),
                    n => brut.extend_from_slice(&buf[..n]),
                }
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), echange).await.ok().flatten().unwrap_or((None, "délai".into()))
    }

    /// LA MESURE : par le routeur réel, une identité SSO dont l'en-tête porte espace et tabulation autour du nom est
    /// servie en HTTP/2 (h2c) SOUS CE NOM, blancs compris (h2 ne rogne pas la valeur, `auth.rs` non plus), et consignée
    /// à l'inventaire des accès sous ce nom ; en HTTP/1.1, sous le nom rogné. L'inventaire plafonné l'a perdu : le
    /// tableau qu'elle tenait lui est rendu sous le nom qu'elle porte, comme à la forme rognée.
    ///
    /// MUTATION : `CO1C_FORME_SANS_BLANC_DE_BORD` (blanc en tête ou en fin refusé).
    #[tokio::test]
    async fn co1_nom_presente_en_http2_par_le_sso_garde_ses_blancs_et_reprend_son_tableau() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        const SECRET: &str = "secret-de-bord-co1b";
        let (mut st, _p, jeu) = co1_etat("entete");
        st.sso_secret = Arc::new(SECRET.into());
        st.installation_ouverte.store(false, std::sync::atomic::Ordering::SeqCst);
        let addr = router_serve(st.clone()).await;
        for (presente, rogne) in [("\t co1-eve@corp.example \t", "co1-eve@corp.example"), (" co1 eve\t", "co1 eve")] {
            let entetes = [("x-plume-sso-secret", SECRET), ("x-authentik-username", presente), ("x-authentik-groups", "")];
            let (code, t) = router_probe_envoi(addr, "GET", "/api/me", None, &entetes, "").await;
            assert_eq!((code, co1_json(&t)["user"].as_str()), (200, Some(rogne)), "HTTP/1.1, {presente:?} : servi rogné : {t}");
            let (statut, corps) = co1_h2c_get(addr, "/api/me", &entetes).await;
            let v: Value = serde_json::from_str(&corps).unwrap_or(Value::Null);
            assert_eq!((statut, v["user"].as_str(), v["auth_method"].as_str()), (Some(0x88), Some(presente), Some("sso")), "HTTP/2, {presente:?} : servi entier : {corps}");
            assert_eq!(co1_compte_nom(&st, "SELECT COUNT(*) FROM acces_observe WHERE nom=?1", presente), 1, "{presente:?} : consigné sous ce nom");
            co1_ecrire(&st, "DELETE FROM acces_observe");
            for nom in [presente, rogne] {
                let (code, t) = co1_poser(addr, "adm", jeu.prive, &json!({ "owner": nom }).to_string()).await;
                assert_eq!((code, co1_json(&t)["owner"].as_str(), co1_json(&t)["owner_known"].as_bool()), (200, Some(nom), Some(false)), "{nom:?} : son tableau lui est rendu, inventaire perdu : {t}");
                assert_eq!(co1_texte(&st, &format!("SELECT owner FROM dashboard WHERE id={}", jeu.prive)), nom, "{nom:?} : écrit");
            }
        }
    }

    fn co1_compte_nom(st: &AppState, sql: &str, nom: &str) -> i64 {
        st.db.lock().query_row(sql, params![nom], |r| r.get(0)).unwrap_or_else(|e| panic!("relecture `{sql}` : {e}"))
    }

    // -------------------------------------------------------------------------------------
    // (21) la phrase de la création locale d'un nom tenu dit le refus que la création rend vraiment
    // -------------------------------------------------------------------------------------

    /// Le statut et l'erreur de la création réelle d'un compte local de ce nom (`user_create`, secret des gestes présenté).
    async fn co1_creer_le_compte(st: &AppState, nom: &str) -> (u16, Value) {
        co1_creer_le_compte_par(st, co1_identite("adm", "admin", "default"), nom).await
    }

    /// Le même, demandé par l'identité donnée.
    async fn co1_creer_le_compte_par(st: &AppState, qui: AuthUser, nom: &str) -> (u16, Value) {
        let r = crate::handlers::users_lookups::user_create(
            State(st.clone()),
            crate::secret_des_gestes::presente_de_test(),
            Extension(qui),
            Json(json!({ "name": nom, "password": CO1_MDP, "role": "viewer" })),
        )
        .await;
        let code = r.status().as_u16();
        let octets = axum::body::to_bytes(r.into_body(), 1 << 20).await.expect("corps de la création");
        (code, serde_json::from_slice(&octets).unwrap_or_else(|_| json!(String::from_utf8_lossy(&octets))))
    }

    /// LA MESURE : un nom sans compte posé propriétaire, puis la création réelle d'un compte local de ce nom. Nom de la
    /// forme d'un compte local, sans plan de contrôle : la phrase dit le 409 de ce qu'il tient, et la création rend ce 409
    /// avec le détail. Courriel, ou préfixe réservé `eng-cred-` : la phrase dit qu'aucun compte de ce nom ne se crée, et
    /// la création rend 400 (sa forme), pas le 409 de ce qu'il tient. Sous plan de contrôle : la phrase dit le refus du
    /// mode, et la création rend le 409 de l'identité de plateforme ; un courriel y reçoit la phrase de la forme, et la
    /// création son 400 ; l'identité de la démonstration y reçoit la phrase du plan, qui porte la réserve des noms
    /// réservés, et la création rend son propre 409.
    ///
    /// MUTATIONS : `CO1C_PHRASE_UNIQUE` (la phrase du 409 servie partout, la forme d'avant), `CO1C_PHRASE_SANS_PLAN`
    /// (le plan de contrôle non jugé), `CO1C_PHRASE_SANS_PREFIXE` (le préfixe réservé non jugé),
    /// `VM_PH_ORDRE` (le plan jugé avant la forme), `VM_PH_SOUS_PLAN_SANS_RESERVE` (la phrase sous plan
    /// remise à son texte sans la réserve).
    #[tokio::test]
    async fn co1_phrase_de_la_creation_d_un_nom_tenu_dit_le_refus_que_rend_la_creation() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, jeu) = co1_etat("phrase-creation");
        let addr = co1_route_seule(st.clone(), co1_identite("adm", "admin", "default")).await;
        for (nom, phrase, code_de_creation, erreur) in [
            ("co1-zed", CO1_TENU, 409, json!(crate::handlers::users_lookups::CAUSE_NOM_TENU_PAR_UNE_IDENTITE_SANS_COMPTE)),
            ("co1-zed@corp.example", CO1_TENU_HORS_FORME_LOCALE, 400, json!("nom invalide (alphanumérique, . _ - uniquement)")),
            ("eng-cred-co1zed", CO1_TENU_HORS_FORME_LOCALE, 400, json!("préfixe 'eng-cred-' réservé aux credentials d'engagement")),
        ] {
            let (code, t) = co1_poser_seul(addr, jeu.prive, &json!({ "owner": nom }).to_string()).await;
            assert_eq!((code, co1_json(&t)["account_consequence"].as_str()), (200, Some(phrase)), "{nom} : la phrase servie : {t}");
            let (code, corps) = co1_creer_le_compte(&st, nom).await;
            let servie = if corps.is_object() { corps["error"].clone() } else { corps.clone() };
            assert_eq!((code, servie), (code_de_creation, erreur), "{nom} : la création rend le refus que la phrase dit : {corps}");
        }

        // Sous plan de contrôle : l'administrateur d'un tenant pose un nom de la forme d'un compte local, un courriel, puis l'identité de la démonstration.
        const T: &str = "co1c-t";
        let (st, _dir) = mk_mode1_state();
        let super_admin = AuthUser { name: "co1-op".into(), role: "admin".into(), tenant: "default".into(), is_superadmin: true, method: "basic".into(), csrf: String::new(), env: None };
        let r = tenant_create(State(st.clone()), crate::secret_des_gestes::presente_de_test(), Extension(super_admin), Json(json!({ "id": T, "name": T, "admin": "co1-x" }))).await;
        assert_eq!(r.status().as_u16(), 201, "fixture : tenant créé");
        let base = match st.tenants.handle_ouverte_lu(T) {
            Ok(OuvertureDuTenant::Servie(h)) => h,
            _ => panic!("fixture : base du tenant"),
        };
        base.lock().execute("INSERT INTO dashboard(id,name,created,owner,visibility) VALUES(70707,'privé',1000,'alice','private')", []).expect("fixture : tableau");
        let addr = co1_route_seule(st.clone(), co1_identite("co1-tadm", "admin", T)).await;
        // La forme est jugée avant le plan (un courriel rend 400 sous plan aussi), et un nom réservé reçoit son propre
        // 409, que la phrase sous plan réserve sans dire si le nom posé l'est.
        for (nom, phrase, code_de_creation, erreur) in [
            ("co1-zed", CO1_TENU_SOUS_PLAN, 409, json!(crate::handlers::users_lookups::CAUSE_COMPTE_NON_CREE_IDENTITE_DE_PLATEFORME)),
            ("co1-zed@corp.example", CO1_TENU_HORS_FORME_LOCALE, 400, json!("nom invalide (alphanumérique, . _ - uniquement)")),
            (crate::auth::IDENTITE_DE_LA_DEMONSTRATION, CO1_TENU_SOUS_PLAN, 409, json!(crate::handlers::users_lookups::CAUSE_NOM_DE_L_IDENTITE_DE_LA_DEMONSTRATION)),
        ] {
            let (code, t) = co1_poser_seul(addr, 70707, &json!({ "owner": nom }).to_string()).await;
            let servie = co1_json(&t)["account_consequence"].as_str().map(str::to_string);
            assert_eq!((code, servie.as_deref()), (200, Some(phrase)), "sous plan, {nom} : la phrase servie : {t}");
            if phrase == CO1_TENU_SOUS_PLAN {
                assert!(servie.as_deref().unwrap_or("").contains(CO1_RESERVE_DES_NOMS_RESERVES), "sous plan, {nom} : la phrase porte la réserve des noms réservés : {t}");
            }
            let (code, corps) = co1_creer_le_compte_par(&st, co1_identite("co1-tadm", "admin", T), nom).await;
            let servie = if corps.is_object() { corps["error"].clone() } else { corps.clone() };
            assert_eq!((code, servie), (code_de_creation, erreur), "sous plan, {nom} : la création rend le refus que la phrase dit : {corps}");
        }
    }

    // -------------------------------------------------------------------------------------
    // (22) la création d'un compte local au nom vide, ou fait de blancs, est refusée et n'écrit rien
    // -------------------------------------------------------------------------------------

    /// La borne « non vide » de la forme d'un compte local (`users_lookups::forme_d_un_nom_de_compte_local`), jugée sur le
    /// nom rogné par le corps : `""` puis `"   "` rendent le 400 de la forme, et la table des comptes n'a aucune ligne
    /// de plus, ni de nom vide.
    ///
    /// MUTATION : `VM_FL_VIDE` (le vide admis par la forme).
    #[tokio::test]
    async fn co1_creation_d_un_compte_au_nom_vide_ou_blanc_refusee_sans_rien_ecrire() {
        let _env = crate::tests::VERROU_ENV_PROCESSUS.read();
        let (st, _p, _jeu) = co1_etat("nom-vide");
        let avant = co1_compte(&st, "SELECT COUNT(*) FROM user");
        for nom in ["", "   "] {
            let (code, corps) = co1_creer_le_compte(&st, nom).await;
            assert_eq!((code, corps), (400, json!("nom invalide (alphanumérique, . _ - uniquement)")), "{nom:?} : le 400 de la forme");
            assert_eq!(
                (co1_compte(&st, "SELECT COUNT(*) FROM user"), co1_compte(&st, "SELECT COUNT(*) FROM user WHERE trim(name)=''")),
                (avant, 0),
                "{nom:?} : rien n'est écrit dans la table des comptes"
            );
        }
    }
}
