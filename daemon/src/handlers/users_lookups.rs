//! Comptes utilisateurs (réservé admin) et tables de correspondance (lookups) : CRUD utilisateurs
//! (`users_list`/`user_create`/`user_delete`/`user_update`) et lookups (`value_to_lookup_str`/
//! `build_lookup_kv`, `lookups_list`/`lookup_upload`/`lookup_delete`).
//! Extrait de main.rs (refactor split #25 — byte-identique).
use crate::*;
use crate::handlers::transaction_validee::{ouvrir_la_transaction_du_geste, valider_la_transaction};
use rusqlite::OptionalExtension;

// ---------- comptes utilisateurs (réservé admin via auth_guard) ----------
pub(crate) async fn users_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    crate::req_conn!(st, au, conn);
    // `P10.7-f` (rang 1) — « QUI A ACCÈS » EST LU ENTIÈREMENT OU AVOUÉ. Avant : deux `unwrap()` (une
    // panique n'est pas un aveu) puis `rows.flatten()` — un compte dont la ligne ne se décode pas
    // disparaissait de la liste que l'AUDIT lit, sans un mot. Soldé en bloc ; sur échec, la liste n'est
    // pas ÉTABLIE et le corps le dit par `error`, au lieu d'un inventaire d'accès rassurant.
    let lues: rusqlite::Result<Vec<Value>> = conn
        .prepare("SELECT id,name,role,created FROM user ORDER BY id")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                    "role": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
    // P11.5-c — QUI A ACCÈS. `user` ne porte QUE les comptes que le produit crée : un compte d'annuaire
    // externe (SSO d'en-têtes) accède sans jamais y avoir de ligne. `acces` est l'inventaire de CEUX QUI
    // ACCÈDENT, quelle que soit leur provenance, consigné au choke-point d'authentification. Rendu À CÔTÉ
    // de `users` (jamais fondu dedans) : `users` reste la liste GÉRABLE ici (créer/éditer/supprimer),
    // `acces` est un CONSTAT, y compris pour des comptes que cette console ne peut pas administrer.
    // Aucun secret n'y figure — cf. `acces_observe`, la table n'en porte aucun.
    let acces = crate::acces_observe::inventaire_des_acces(&conn);
    Json(corps_de_la_liste_des_comptes(&au.name, lues, acces))
}

/// LE CORPS DE `GET /api/users`, DEUX LECTURES ET QUATRE ISSUES (`P10.20-b`). Avant, l'inventaire des
/// accès rendait une liste VIDE ou TRONQUÉE sur une lecture ratée, et ce corps la servait sous `acces`
/// comme un constat — l'écran peignait alors « aucun accès observé », l'inventaire RASSURANT que la ligne
/// `users` refuse juste au-dessus. Désormais :
///   * les deux lues : `{users, me, acces}`, octet pour octet la forme d'avant ;
///   * `users` lue, `acces` non : `acces: []` PLUS `acces_non_lu` (la phrase nommée), aucun `error` —
///     les comptes gérables ici sont établis, l'inventaire ne l'est pas ;
///   * `users` non lue, `acces` lue : `corps_de_liste_illisible`, inchangé ;
///   * aucune des deux : `corps_de_listes_illisibles` NOMME les deux dans `non_lus`, et `acces_non_lu`
///     est posé aussi — la console lit la même clé dans les deux cas.
/// La cause du moteur va au journal, jamais dans le corps.
pub(crate) fn corps_de_la_liste_des_comptes(
    me: &str,
    lues: rusqlite::Result<Vec<Value>>,
    acces: Result<Vec<Value>, crate::acces_observe::InventaireNonLu>,
) -> Value {
    use crate::acces_observe::{CAUSE_INVENTAIRE_DES_ACCES_NON_LU, CLE_ACCES_NON_LU};
    let acces = acces.map_err(|e| {
        eprintln!("[users_list] inventaire des accès NON LU ({}) : {}", e.etape(), e.cause());
    });
    match (lues, acces) {
        (Ok(locaux), Ok(acces)) => json!({ "users": locaux, "me": me, "acces": acces }),
        (Ok(locaux), Err(())) => {
            let mut corps = json!({ "users": locaux, "me": me, "acces": [] });
            corps[CLE_ACCES_NON_LU] = json!(CAUSE_INVENTAIRE_DES_ACCES_NON_LU);
            corps
        }
        (Err(_), Ok(acces)) => {
            crate::handlers::liste_bornee::corps_de_liste_illisible(json!({ "me": me, "acces": acces }), "users")
        }
        (Err(_), Err(())) => {
            let mut corps = json!({ "me": me });
            corps[CLE_ACCES_NON_LU] = json!(CAUSE_INVENTAIRE_DES_ACCES_NON_LU);
            crate::handlers::liste_bornee::corps_de_listes_illisibles(corps, &["users", "acces"])
        }
    }
}

/// `P10.29-l` — la phrase servie au client quand l'écriture ou la trace d'audit d'un geste de compte, de table
/// d'enrichissement ou de jeton est refusée (transaction annulée, rien de changé). Phrase FIXE : le texte du moteur
/// SQLite ne part jamais au client, il va au journal seul (règle de la vague AA). Statut 500 inchangé.
pub(crate) const PHRASE_ECHEC_TRANSACTION_AUDIT: &str = "échec transaction audit (aucune modification)";

/// `P10.29-l` — journalise la cause du moteur (le geste et le nom visé, jamais un mot de passe, un hash, un jeton ni
/// le contenu d'une table), avec l'identifiant de corrélation servi au client, puis sert la phrase fixe en 500.
pub(crate) fn servir_l_echec_de_la_transaction_d_audit(journal: &str, geste: &str, e: &rusqlite::Error) -> Response {
    let (id, r) = crate::err_json_et_identifiant(StatusCode::INTERNAL_SERVER_ERROR, PHRASE_ECHEC_TRANSACTION_AUDIT);
    let id = id.unwrap_or_default();
    eprintln!("[{id}] {journal} WARN {geste} refusé : transaction d'audit annulée, aucune modification ({e})");
    r
}

/// La forme qu'admet `user_create` pour le nom d'un compte local (non vide ; lettres et chiffres ASCII, `.`, `_`, `-`),
/// jugée sur le nom après rognage du corps. `P11.25-f` — lue aussi par `dashboards::dash_owner_set` pour dire, d'un nom
/// sans compte posé propriétaire, si sa création locale est refusée par ce qu'il tient ou par sa forme.
pub(crate) fn forme_d_un_nom_de_compte_local(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

pub(crate) async fn user_create(
    State(st): State<AppState>,
    secret_des_gestes: crate::secret_des_gestes::SecretDesGestesPresente,
    Extension(au): Extension<AuthUser>,
    Json(b): Json<Value>,
) -> Response {
    let name = b.trimmed("name");
    let pw = b.str_field("password");
    let role = match b.get("role").and_then(|v| v.as_str()) {
        Some("admin") => "admin",
        Some("viewer") => "viewer",
        _ => "editor",
    };
    if !forme_d_un_nom_de_compte_local(&name) {
        return (StatusCode::BAD_REQUEST, "nom invalide (alphanumérique, . _ - uniquement)").into_response();
    }
    // MODE ENGAGEMENT : le préfixe `eng-cred-` est RÉSERVÉ aux credentials mintés par le provisioning
    // d'engagement (compte scopé + hard-expiry). L'interdire à la création interactive garantit qu'aucun
    // compte durable ne peut usurper ce discriminant du chemin d'auth (hard-expiry + no-cache).
    if name.starts_with(ENG_CRED_PREFIX) {
        return (StatusCode::BAD_REQUEST, "préfixe 'eng-cred-' réservé aux credentials d'engagement").into_response();
    }
    // `P10.24-u` — LE NOM DE L'ADMINISTRATEUR DE CONFIGURATION EST RÉSERVÉ, ICI COMME À LA FÉDÉRATION (même règle,
    // `reserved_static_admin`). Mesuré le 2026-09-24 sur la forme d'avant : `root`, administrateur de configuration
    // (graine du second facteur active, une requête enregistrée et un instantané capturé au rôle `admin` à son nom),
    // `adm` crée `root` `viewer` — 200. Son mot de passe de configuration rend alors 401 (la ligne créée fait
    // autorité) ; il rendait encore 200, rôle `admin`, tant que le cache d'authentification gardait sa dernière
    // connexion (cinq minutes : la création ne le vide pas). Le nouveau titulaire, avec son propre mot de passe, était
    // arrêté au second facteur de l'administrateur de configuration, puis, avec un code de CETTE graine, recevait une
    // session `viewer` qui listait sa requête privée et son instantané avec le jeton. Jugé AVANT le hachage : c'est
    // un fait de configuration, aucune lecture de la base n'y entre.
    if crate::handlers::idp::reserved_static_admin(&st) == Some(name.as_str()) {
        return err_json(StatusCode::CONFLICT, CAUSE_NOM_DE_L_ADMINISTRATEUR_DE_CONFIGURATION);
    }
    // `P10.25-h` — LE NOM DE LA DÉMONSTRATION PUBLIQUE EST RÉSERVÉ, QU'ELLE SOIT ACTIVE OU NON. Mesuré le 2026-09-25 sur la
    // forme d'avant, démonstration active : `adm` crée `demo` (`editor`) — 200 ; ce compte pose par son mot de passe
    // une requête privée et ses préférences, et possède un tableau de bord privé ; tout visiteur ANONYME (aucun
    // identifiant, résolu `demo`/`viewer`) liste la requête avec son texte, voit le tableau de bord privé, lit les
    // préférences, SUPPRIME la requête (200 : la liste du compte est vide ensuite) et ÉCRASE les préférences. La
    // démonstration inactive, la création rendait 200 aussi : le compte serait livré à l'anonyme au premier démarrage
    // avec `PLUME_PUBLIC_DEMO=1`. Jugé AVANT le hachage : c'est un fait du code, aucune lecture n'y entre. LES JETONS NE
    // SONT PAS RÉSERVÉS, ET C'EST MESURÉ : un compte local au nom d'un jeton de source de données, d'un jeton d'agent ou
    // de l'hôte qu'il porte ne reçoit rien du jeton ni ne lui cède rien (le jeton ne tient aucun objet par son nom, ne
    // s'authentifie que par son secret et sur ses routes — 401 sur les requêtes enregistrées —, et la réponse d'agent
    // exige le rôle `agent`, que la table des comptes ne donne pas — 403).
    if name == crate::auth::IDENTITE_DE_LA_DEMONSTRATION {
        return err_json(StatusCode::CONFLICT, CAUSE_NOM_DE_L_IDENTITE_DE_LA_DEMONSTRATION);
    }
    // POLITIQUE MDP (item 3) — à la CRÉATION du compte uniquement (les comptes existants intacts).
    if pw.chars().count() < PASSWORD_MIN_CHARS {
        return (StatusCode::BAD_REQUEST, format!("mot de passe trop court (≥ {PASSWORD_MIN_CHARS} caractères)")).into_response();
    }
    // `P10.24-e` — L'IDENTITÉ VIT DANS LE PLAN DE CONTRÔLE : la ligne de tenant que cette route poserait porterait un
    // mot de passe qu'aucune connexion ne lit (`state::lookup_basic_ident_lu` lit `platform_user`), la même crédence
    // inerte que `user_update` refuse (sa cause du mot de passe non posé, identité de plateforme). Mesuré sur la forme
    // d'avant (mutant « BA6C_UC_SANS_REFUS ») : `200`, la ligne posée avec son haché, et la connexion de ce nom par ce
    // mot de passe rend `401`. Jugé après la
    // validation du corps (ses refus gardent leur ordre) et AVANT le secret des gestes et le hachage : rien n'est
    // essayé, haché, écrit ni inscrit. Sans plan de contrôle — mode 0, et mode multi-tenant DÉGRADÉ (initialisation du
    // plan échouée, `server/mod.rs`) — l'identité est la base unique : la création y reste admise
    // (`rgsc_mode_degrade_les_gestes_de_compte_suivent_le_mode_0`).
    if st.tenants.control.is_some() {
        return err_json(StatusCode::CONFLICT, CAUSE_COMPTE_NON_CREE_IDENTITE_DE_PLATEFORME);
    }
    // `P10.24-m` — CRÉER UN COMPTE POSE UN ACCÈS QUI SURVIT À LA SESSION : le droit (route réservée administrateur) ET le
    // secret des gestes, jugé après la validation du corps (un corps irrecevable n'engage aucun essai) et avant toute
    // écriture. TOUT RÔLE, et non le seul administrateur : un compte `viewer` lit toute la télémétrie de sécurité
    // aussi longtemps qu'il vit, et une session volée qui s'en crée un garde sa lecture après la révocation.
    if let Err(refus) = crate::secret_des_gestes::exiger_le_secret_des_gestes(&st, &secret_des_gestes, &au.name, &format!("création du compte '{name}' (rôle {role})")) {
        return refus;
    }
    let hash = hash_pw(pw);
    crate::req_conn!(st, au, conn);
    // AUDIT D'IDENTITÉ : création de compte = mutation d'IDENTITÉ -> AUDIT fail-closed DANS la transaction (patron
    // audit_config_change des lookups/notifiers). Sans trace, un admin compromis plante une persistance
    // (nouvel admin) invisible. Le hash n'est JAMAIS mis dans l'audit — seuls actor/target/rôle. Créer un
    // ADMIN = sévérité 4 (HIGH, alertable) ; editor/viewer = 3.
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "comptes", "création d'un compte", CAUSE_COMPTE_NON_CREE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    // `P10.24-u` — CE QUE LE NOM TIENT DÉJÀ SANS COMPTE, lu SOUS le verrou d'écriture de la création : rien ne peut
    // s'y ajouter entre la lecture et l'écriture. Voir `ce_que_le_nom_tient_sans_compte`.
    match ce_que_le_nom_tient_sans_compte(&conn, &name) {
        Ok(None) => {}
        Ok(Some(tenue)) => {
            let _ = conn.execute_batch("ROLLBACK");
            return (StatusCode::CONFLICT, Json(json!({ "error": CAUSE_NOM_TENU_PAR_UNE_IDENTITE_SANS_COMPTE, "ce_que_le_nom_tient": tenue })))
                .into_response();
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            eprintln!("[comptes] WARN création du compte '{name}' refusée : nom non vérifié ({e})");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_NOM_NON_VERIFIE_COMPTE_NON_CREE);
        }
    }
    let sev = if role == "admin" { 4 } else { 3 };
    let outcome: rusqlite::Result<i64> = (|| {
        conn.execute("INSERT INTO user(name,hash,role) VALUES(?1,?2,?3)", params![name, hash, role])?;
        let id = conn.last_insert_rowid();
        audit_config_change(
            &conn, "config.user.create",
            &format!("compte '{name}' (rôle {role}) créé par {}", au.name), sev,
            &format!("compte utilisateur '{name}' créé (rôle {role}) par {}", au.name),
            &json!({ "action": "config.user.create", "kind": "user", "target": name, "role": role, "actor": au.name }).to_string(),
        )?;
        Ok(id)
    })();
    match outcome {
        // `P10.24-x` — l'identifiant n'est rendu qu'une fois la transaction VALIDÉE.
        Ok(id) => match valider_la_transaction(&conn) {
            Ok(()) => Json(json!({ "id": id })).into_response(),
            Err(e) => {
                eprintln!("[comptes] WARN création du compte '{name}' NON validée : {e}");
                err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_CREE_COMMIT_REFUSE)
            }
        },
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK"); // fail-closed : rien de persisté sans audit
            // distinguer un conflit de nom (UNIQUE) d'un vrai échec d'audit — même sémantique 409 qu'avant.
            let es = e.to_string();
            if es.contains("UNIQUE") || es.contains("constraint") {
                (StatusCode::CONFLICT, "ce nom de compte existe déjà").into_response()
            } else {
                servir_l_echec_de_la_transaction_d_audit("[comptes]", &format!("création du compte '{name}'"), &e)
            }
        }
    }
}

/// `P10.24-u` — LE NOM DE L'ADMINISTRATEUR DE CONFIGURATION NE DEVIENT PAS UN COMPTE.
pub(crate) const CAUSE_NOM_DE_L_ADMINISTRATEUR_DE_CONFIGURATION: &str = "NOM RÉSERVÉ, C'EST L'ADMINISTRATEUR DE \
     CONFIGURATION : ce nom est celui du compte d'administration que pose la configuration du démon, sans ligne dans \
     la table des comptes. Un compte de ce nom le masquerait — la table des comptes fait autorité, son mot de passe de \
     configuration ne serait plus consulté — et hériterait de ce qu'il tient par son nom : graine du second facteur, \
     requêtes, tableaux de bord, instantanés. Choisissez un autre nom. Rien n'est écrit.";

/// `P10.25-h` — LE NOM DE LA DÉMONSTRATION PUBLIQUE NE DEVIENT PAS UN COMPTE. Servie par `user_create` et par l'assistant
/// d'installation (`setup_post`, `P10.28-j`). CORRECTION DE VÉRIFICATION : la phrase d'avant disait qu'un tel compte
/// livrerait ce qu'il tient à l'anonyme, « que l'anonyme lirait, modifierait et supprimerait » — faux deux fois depuis ce
/// lot : l'anonyme n'écrit plus rien (`P10.28-i`), et la démonstration ne s'active plus au-dessus d'un compte de ce nom
/// (`P10.28-j`). Ce que la réservation tient encore, et que la phrase dit : ce nom est celui de tout visiteur anonyme,
/// et un compte qui le prendrait interdirait la démonstration sur cette instance.
pub(crate) const CAUSE_NOM_DE_L_IDENTITE_DE_LA_DEMONSTRATION: &str = "NOM RÉSERVÉ, C'EST L'IDENTITÉ DE LA \
     DÉMONSTRATION PUBLIQUE : quand la démonstration est active, le démon sert sous ce nom tout visiteur anonyme, sans \
     identifiant. Un compte de ce nom partagerait son nom avec eux : la démonstration refuserait alors de s'activer sur \
     cette instance (elle s'active par la configuration, au redémarrage, et jamais sur un nom qui appartient déjà à \
     quelqu'un — sinon l'anonyme lirait ce que ce compte tient : requêtes enregistrées, tableaux de bord privés, \
     préférences). Choisissez un autre nom. Rien n'est écrit.";

/// `P10.24-u` — UN NOM TENU SANS COMPTE LOCAL NE DEVIENT PAS UN COMPTE À MOT DE PASSE.
pub(crate) const CAUSE_NOM_TENU_PAR_UNE_IDENTITE_SANS_COMPTE: &str = "NOM TENU PAR UNE IDENTITÉ SANS COMPTE LOCAL : \
     ce nom a accédé par l'annuaire externe (SSO d'en-têtes), ou tient encore, sans ligne dans la table des comptes, \
     des objets, une graine du second facteur ou des préférences — le détail est dans `ce_que_le_nom_tient`. Un compte \
     à mot de passe de ce nom en hériterait, et partagerait son nom avec une identité de l'annuaire, hors de portée de \
     l'annuaire qui la révoque. Choisissez un autre nom ; un nom de l'annuaire devient un compte par la fédération \
     (OIDC, SAML, LDAP), sans mot de passe local. Rien n'est écrit.";

/// `P10.24-u` — la vérification du nom n'a pas eu lieu : aucun compte ne se crée sur un nom non vérifié.
pub(crate) const CAUSE_NOM_NON_VERIFIE_COMPTE_NON_CREE: &str = "COMPTE NON CRÉÉ, NOM NON VÉRIFIÉ : la base n'a pas \
     pu dire si ce nom est déjà tenu par une identité sans compte local (lecture refusée ou table illisible), et un \
     compte ne se crée pas sur un nom qu'on n'a pas pu vérifier. Réessayez. Rien n'est écrit.";

/// `P10.24-x` — le `COMMIT` de la création refusé.
pub(crate) const CAUSE_COMPTE_NON_CREE_COMMIT_REFUSE: &str = "COMPTE NON CRÉÉ : la base n'a pas validé la \
     transaction (COMMIT refusé) et l'a annulée — ni le compte ni sa trace d'audit ne sont écrits. Réessayez ; si le \
     refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_COMPTE_NON_CREE_TRANSACTION_NON_OUVERTE: &str = "COMPTE NON CRÉÉ : la base n'a pas pris la \
     transaction de la création (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : ni le compte ni sa trace d'audit ne sont écrits. Réessayez ; s'il est refusé \
     encore, l'écrivain est occupé ou bloqué.";

/// `P10.24-x` — le `COMMIT` de la suppression refusé.
pub(crate) const CAUSE_COMPTE_NON_SUPPRIME_COMMIT_REFUSE: &str = "COMPTE NON SUPPRIMÉ : la base n'a pas validé la \
     transaction (COMMIT refusé) et l'a annulée — le compte, ses objets, ses jetons, sa graine du second facteur, ses \
     préférences et ses sessions sont intacts, et ni ses échecs de connexion ni le frein de son second facteur ne \
     sont oubliés. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_COMPTE_NON_SUPPRIME_TRANSACTION_NON_OUVERTE: &str = "COMPTE NON SUPPRIMÉ : la base n'a pas \
     pris la transaction du retrait (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : le compte, ses objets, ses jetons, sa graine du second facteur, ses \
     préférences et ses sessions sont intacts, et ni ses échecs de connexion ni le frein de son second facteur ne \
     sont oubliés. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

/// `P10.24-x` — le `COMMIT` de la modification refusé.
pub(crate) const CAUSE_COMPTE_NON_MODIFIE_COMMIT_REFUSE: &str = "COMPTE NON MODIFIÉ : la base n'a pas validé la \
     transaction (COMMIT refusé) et l'a annulée — ni son rôle ni son mot de passe n'ont changé, et ses sessions ne sont \
     pas révoquées. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_COMPTE_NON_MODIFIE_TRANSACTION_NON_OUVERTE: &str = "COMPTE NON MODIFIÉ : la base n'a pas pris \
     la transaction de la modification (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : ni son rôle ni son mot de passe n'ont changé, et ses sessions ne sont pas \
     révoquées. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";

/// `P10.20-b` (rang quatre) — le compte visé par une suppression n'a pas pu être lu (la forme d'avant : 404 « compte
/// introuvable »).
pub(crate) const CAUSE_COMPTE_NON_SUPPRIME_CIBLE_NON_LUE: &str = "COMPTE NON SUPPRIMÉ, COMPTE NON LU : la base n'a pas \
     pu lire le compte visé (lecture refusée ou table illisible) — on ne sait pas s'il existe, et rien n'est supprimé : \
     le compte, ses objets, ses jetons et ses sessions sont intacts, rien n'est attesté. Réessayez ; si le refus \
     persiste, la base est illisible ou verrouillée.";
/// `P10.20-b` (rang quatre) — les administrateurs n'ont pas pu être comptés avant la suppression d'un administrateur
/// (la forme d'avant affirmait « dernier administrateur »).
pub(crate) const CAUSE_COMPTE_NON_SUPPRIME_ADMINISTRATEURS_NON_COMPTES: &str = "COMPTE NON SUPPRIMÉ, ADMINISTRATEURS \
     NON COMPTÉS : la base n'a pas pu compter les administrateurs (lecture refusée ou table illisible), et un \
     administrateur ne se supprime pas sans savoir s'il est le dernier. Ce refus ne dit PAS qu'il l'est. Rien n'est \
     supprimé ni attesté. Réessayez ; si le refus persiste, la base est illisible ou verrouillée.";
/// `P10.20-b` (rang quatre) — le compte visé par une modification n'a pas pu être lu (la forme d'avant : 404 « compte
/// introuvable »).
pub(crate) const CAUSE_COMPTE_NON_MODIFIE_CIBLE_NON_LUE: &str = "COMPTE NON MODIFIÉ, COMPTE NON LU : la base n'a pas \
     pu lire le compte visé (lecture refusée ou table illisible) — on ne sait pas s'il existe, et rien n'est changé : \
     ni son rôle ni son mot de passe, ses sessions ne sont pas révoquées, aucun essai de mot de passe n'est engagé, \
     rien n'est attesté. Réessayez ; si le refus persiste, la base est illisible ou verrouillée.";
/// `P10.20-b` (rang quatre) — les administrateurs n'ont pas pu être comptés avant la rétrogradation d'un administrateur
/// (la forme d'avant affirmait « dernier administrateur »).
pub(crate) const CAUSE_COMPTE_NON_MODIFIE_ADMINISTRATEURS_NON_COMPTES: &str = "COMPTE NON MODIFIÉ, ADMINISTRATEURS \
     NON COMPTÉS : la base n'a pas pu compter les administrateurs (lecture refusée ou table illisible), et un \
     administrateur ne se rétrograde pas sans savoir s'il est le dernier. Ce refus ne dit PAS qu'il l'est. Ni son rôle \
     ni son mot de passe ne changent, aucun essai de mot de passe n'est engagé, rien n'est attesté. Réessayez ; si le \
     refus persiste, la base est illisible ou verrouillée.";

/// `P10.24-x` — le `COMMIT` d'un chargement ou d'une suppression de table d'enrichissement refusé.
pub(crate) const CAUSE_TABLE_D_ENRICHISSEMENT_INCHANGEE: &str = "TABLE D'ENRICHISSEMENT INCHANGÉE : la base n'a pas \
     validé la transaction (COMMIT refusé) et l'a annulée — le contenu d'avant est intact et aucune trace n'est écrite. \
     Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_TABLE_D_ENRICHISSEMENT_INCHANGEE_TRANSACTION_NON_OUVERTE: &str = "TABLE D'ENRICHISSEMENT \
     INCHANGÉE : la base n'a pas pris la transaction de ce geste (BEGIN refusé : verrou tenu, ou transaction d'un \
     autre geste pendante sur l'écrivain) — RIEN n'est écrit : le contenu d'avant est intact et aucune trace n'est \
     écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";
/// AVEU `P10.20-l` (vague AI) — la table d'enrichissement à supprimer n'a pas été lue (la forme d'avant, `.is_err()`,
/// rendait 404 « lookup introuvable ») : rien n'est supprimé, aucune transaction n'est ouverte.
pub(crate) const CAUSE_TABLE_D_ENRICHISSEMENT_NON_SUPPRIMEE_NON_LUE: &str = "TABLE D'ENRICHISSEMENT NON SUPPRIMÉE : la \
     base n'a pas rendu cette table — ce n'est PAS « lookup introuvable », c'est une lecture qui n'a pas eu lieu. RIEN \
     n'est supprimé : si elle existe, son contenu est intact et l'enrichissement qui la lit continue, et aucune trace \
     n'est écrite. Réessayez ; si le refus persiste, la table des métadonnées d'enrichissement est illisible.";

/// `P10.24-u` — LES LIGNES HORS OBJETS QUI DONNENT UNE AUTORITÉ À UN NOM : la graine du second facteur (que
/// `login_post` lit par nom) et les préférences. Ce sont celles que `user_delete` purge avec le compte (`P10.24-c`).
const LIGNES_DU_COMPTE_HORS_OBJETS: [(&str, &str); 2] = [("user_mfa", "user"), ("user_pref", "user")];

/// `P10.24-u` — TOUT CE QU'UN NOM TIENT PAR UNE COLONNE D'AUTORITÉ, `(table, colonne)`. Dérivé des listes de la
/// suppression (`P10.24-p`) : un objet que la suppression emporte ou réattribue est, du même geste, un objet que la
/// création refuse de faire hériter. Les colonnes d'ATTESTATION (`created_by` d'un dossier, `acked_by`, `author`…)
/// n'y sont pas : elles n'octroient rien.
fn colonnes_d_autorite_par_nom() -> impl Iterator<Item = (&'static str, &'static str)> {
    OBJETS_PURGES_AVEC_LE_COMPTE
        .into_iter()
        .chain(OBJETS_REATTRIBUES_A_L_AUTEUR.into_iter().map(|table| (table, "owner")))
        .chain(LIGNES_DU_COMPTE_HORS_OBJETS)
}

/// `P10.24-u` — CE QUE TIENT UN NOM QUI N'A PAS DE LIGNE DANS `user`, ET QU'UN COMPTE À MOT DE PASSE DE CE NOM
/// PRENDRAIT. `Ok(None)` : le nom a déjà un compte (la création bute sur l'unicité, comme avant) ou ne tient rien ;
/// `Ok(Some(détail))` : la création est refusée ; `Err` : la lecture n'a pas eu lieu, rien n'est conclu.
///
/// LE DÉFAUT, MESURÉ LE 2026-09-24 SUR LA FORME D'AVANT. `carol`, vue par l'annuaire (SSO d'en-têtes, groupe
/// administrateur, consignée à l'inventaire des accès) et propriétaire d'une requête privée, d'un tableau de bord
/// privé et d'un instantané capturé au rôle `admin` : `adm` crée `carol` `viewer` (200). Le nouveau compte, par son
/// mot de passe, listait la requête et l'instantané, et le jeton servait les données figées (200). Et les en-têtes
/// résolvaient toujours `carol` en `admin` : une requête que le compte local écrivait se lisait par l'identité de
/// l'annuaire — deux authentifications, un seul nom, l'une hors de portée de l'annuaire qui révoque l'autre.
///
/// DEUX CRITÈRES, INDÉPENDANTS :
///  * LE NOM A ACCÉDÉ PAR L'ANNUAIRE (`acces_observe`, méthode `sso`), qu'il tienne ou non des objets : l'annuaire
///    peut le présenter à nouveau à tout moment, et rien ici ne dit qu'il l'a retiré. L'inventaire est la seule
///    trace de ces noms ; il est plafonné, et une vue très ancienne peut en avoir cédé — d'où le second critère ;
///  * LE NOM TIENT DES LIGNES PAR UNE COLONNE D'AUTORITÉ (`colonnes_d_autorite_par_nom`) sans ligne `user` : une
///    identité de l'annuaire sortie de l'inventaire, un administrateur de configuration retiré de la configuration,
///    ou un compte supprimé avant que la suppression n'emporte ses objets (`P10.24-t`, que ce refus borne à la
///    création sans rien nettoyer).
/// Un nom vu comme compte LOCAL (mot de passe, session) puis supprimé n'est pas réservé : la suppression a emporté ce
/// qu'il tenait, et son homonyme se recrée.
///
/// QUAND UN NOM DE L'ANNUAIRE DEVIENT-IL UN COMPTE ? PAR LA FÉDÉRATION SEULEMENT. `idp_provision_user` (OIDC, SAML,
/// LDAP) pose une ligne SANS mot de passe (`IDP_HASH_SENTINEL`) : l'annuaire reste l'autorité qui l'authentifie et
/// le révoque, et c'est le pendant de ce qu'elle refuse déjà — fédérer sur un nom tenu par un compte à mot de passe.
/// Un compte LOCAL, lui, n'est jamais la même personne que l'identité de l'annuaire par la seule parole de celui qui
/// le crée : il prend un autre nom.
///
/// `P10.24-t` — LA FÉDÉRATION LIT LA MÊME CHOSE (`idp::oidc::federer_le_nom`) : elle refuse un nom qui tient des lignes
/// sans compte et que l'annuaire n'a JAMAIS présenté par les en-têtes (le second critère SEUL) ; un nom vu par
/// l'annuaire reste sa voie légitime.
pub(crate) fn ce_que_le_nom_tient_sans_compte(conn: &Connection, nom: &str) -> rusqlite::Result<Option<Value>> {
    let a_un_compte: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM user WHERE name=?1)", params![nom], |r| r.get(0))?;
    if a_un_compte {
        return Ok(None);
    }
    let vu_par_l_annuaire: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM acces_observe WHERE nom=?1 AND methode='sso')",
        params![nom],
        |r| r.get(0),
    )?;
    let mut lignes = serde_json::Map::new();
    for (table, colonne) in colonnes_d_autorite_par_nom() {
        let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE {colonne}=?1"), params![nom], |r| r.get(0))?;
        if n > 0 {
            lignes.insert(table.to_string(), json!(n));
        }
    }
    if !vu_par_l_annuaire && lignes.is_empty() {
        return Ok(None);
    }
    Ok(Some(json!({ "vu_par_l_annuaire": vu_par_l_annuaire, "lignes": lignes })))
}

/// `P10.24-n` — LE COMPTE DE L'ADMINISTRATEUR DE L'ASSISTANT NE SE SUPPRIME PAS.
pub(crate) const CAUSE_COMPTE_DE_L_ASSISTANT_NON_SUPPRIMABLE: &str = "COMPTE NON SUPPRIMÉ, C'EST L'ADMINISTRATEUR \
     DE L'INSTALLATION : ce compte a été posé par l'assistant d'installation, et le démon garde sa crédence hors de \
     la table des comptes. Supprimé, il se reconnecterait en administrateur par son mot de passe d'installation — \
     même réinitialisé, même rétrogradé — jusqu'au redémarrage ; et au redémarrage, sans mot de passe de \
     configuration, le démon repartirait en mode installation, tous les comptes refusés. Pour lui retirer l'accès, \
     réinitialisez son mot de passe : ses sessions tombent. Rien n'est écrit.";

/// `P10.24-e` — LE REMÈDE DES DEUX REFUS DU COMPTE DE L'ASSISTANT, QUAND L'IDENTITÉ VIT DANS LE PLAN DE CONTRÔLE. Le
/// remède du mode 0 (« réinitialisez son mot de passe : ses sessions tombent ») y est IMPOSSIBLE : `user_update` refuse
/// ce geste en `409` (`CAUSE_MOT_DE_PASSE_NON_POSE_IDENTITE_DE_PLATEFORME`), et la crédence de l'assistant est
/// `st.admin`, que la ligne du tenant `default` ne porte pas. Ce qui retire l'accès : ses droits de tenant (la
/// résolution du mode multi-tenant, `rbac::resolve_tenant_access`, n'ouvre un tenant qu'à un droit) ; sa crédence
/// d'installation ne se change que par lui-même (`/api/password`, `session::ou_vit_le_mot_de_passe_de`). Même constat
/// que la cause du mode 0, mot pour mot ; seule la phrase du remède change.
pub(crate) const CAUSE_COMPTE_DE_L_ASSISTANT_NON_SUPPRIMABLE_SOUS_PLAN_DE_CONTROLE: &str = "COMPTE NON SUPPRIMÉ, C'EST \
     L'ADMINISTRATEUR DE L'INSTALLATION : ce compte a été posé par l'assistant d'installation, et le démon garde sa \
     crédence hors de la table des comptes. Supprimé, il se reconnecterait en administrateur par son mot de passe \
     d'installation — même réinitialisé, même rétrogradé — jusqu'au redémarrage ; et au redémarrage, sans mot de passe \
     de configuration, le démon repartirait en mode installation, tous les comptes refusés. Pour lui retirer l'accès en \
     mode multi-tenant, retirez ses droits de tenant (`/api/tenants/{id}/grants`) ; réinitialiser cette ligne n'y \
     ferait rien (la connexion lit le compte de la plateforme, jamais la ligne du tenant), et sa crédence \
     d'installation ne se change que par lui-même (`/api/password`). Rien n'est écrit.";

/// `P10.24-s` — LE COMPTE DE L'ADMINISTRATEUR DE L'ASSISTANT NE SE RÉTROGRADE PAS.
///
/// MESURÉ LE 2026-09-25 SUR LA FORME D'AVANT (témoins `mpra_`) : `adm` rétrograde `viewer` le compte `wiz3` posé par
/// l'assistant — 204 ; l'énoncé de rechargement du démarrage (`server/mod.rs`, `… AND role='admin'`, rejoué par le
/// témoin et épinglé sur sa source) ne rend alors AUCUN administrateur de l'assistant, et sans mot de passe de
/// configuration l'état redémarré est celui de l'installation (`/api/setup-status` : `configured: false`) : toute l'API
/// refusée à tous, et l'installation au porteur du prochain jeton d'installation.
///
/// DÉCISION : REFUSER, comme la suppression (`P10.24-n`), plutôt que recharger sans condition de rôle. Recharger un
/// compte d'assistant rétrogradé garderait l'état « installé » sur la foi d'un compte qui n'administre plus — et
/// l'énoncé de rechargement vit dans `server/mod.rs`, qui n'est pas de ce geste. Le retrait d'accès reste possible :
/// réinitialiser son mot de passe révoque ses sessions (`P10.23-l`).
pub(crate) const CAUSE_COMPTE_DE_L_ASSISTANT_NON_RETROGRADABLE: &str = "RÔLE NON CHANGÉ, C'EST L'ADMINISTRATEUR DE \
     L'INSTALLATION : ce compte a été posé par l'assistant d'installation, et le démon ne le recharge au démarrage que \
     s'il est administrateur. Rétrogradé, il ne serait plus rechargé : sans mot de passe de configuration, le démon \
     repartirait en mode installation, tous les comptes refusés. Pour lui retirer l'accès, réinitialisez son mot de \
     passe : ses sessions tombent. Rien n'est écrit.";

/// `P10.24-e` — même refus sous un plan de contrôle, au remède qui y tient (voir
/// `CAUSE_COMPTE_DE_L_ASSISTANT_NON_SUPPRIMABLE_SOUS_PLAN_DE_CONTROLE`).
pub(crate) const CAUSE_COMPTE_DE_L_ASSISTANT_NON_RETROGRADABLE_SOUS_PLAN_DE_CONTROLE: &str = "RÔLE NON CHANGÉ, C'EST \
     L'ADMINISTRATEUR DE L'INSTALLATION : ce compte a été posé par l'assistant d'installation, et le démon ne le \
     recharge au démarrage que s'il est administrateur. Rétrogradé, il ne serait plus rechargé : sans mot de passe de \
     configuration, le démon repartirait en mode installation, tous les comptes refusés. Pour lui retirer l'accès en \
     mode multi-tenant, retirez ses droits de tenant (`/api/tenants/{id}/grants`) ; réinitialiser cette ligne n'y \
     ferait rien (la connexion lit le compte de la plateforme, jamais la ligne du tenant), et sa crédence \
     d'installation ne se change que par lui-même (`/api/password`). Rien n'est écrit.";

/// `P10.24-e` — les refus du compte de l'assistant servent-ils le remède du plan de contrôle ? Jugé sur le plan, non sur
/// `multi_tenant` : en mode multi-tenant dégradé (plan non initialisé), les routes des droits de tenant exigent le plan
/// absent, et la réinitialisation du mode 0 tient (`rgsc_mode_degrade_les_gestes_de_compte_suivent_le_mode_0`).
fn remede_du_plan_de_controle(st: &AppState) -> bool {
    st.tenants.control.is_some()
}

/// `P10.24-p` — LES OBJETS QU'UN COMPTE POSSÈDE PAR SON NOM ET QUI PASSENT À L'AUTEUR DE SA SUPPRESSION (colonne
/// `owner`). Liste FERMÉE, jamais lue d'un corps : les noms entrent tels quels dans l'énoncé.
const OBJETS_REATTRIBUES_A_L_AUTEUR: [&str; 4] = ["dashboard", "view", "library_panel", "playlist"];

/// `P10.24-p` — LES OBJETS QU'UN COMPTE POSSÈDE PAR SON NOM ET QUI PARTENT AVEC LUI : `(table, colonne du nom)`.
const OBJETS_PURGES_AVEC_LE_COMPTE: [(&str, &str); 2] = [("saved_query", "owner"), ("dashboard_snapshot", "created_by")];

/// `P10.24-p` — les identifiants des lignes de `table` dont `colonne` porte `nom`, lus EN BLOC (une ligne illisible
/// fait échouer la transaction, elle ne disparaît pas du compte rendu).
fn identifiants_au_nom(conn: &Connection, table: &str, colonne: &str, nom: &str) -> rusqlite::Result<Vec<i64>> {
    conn.prepare(&format!("SELECT id FROM {table} WHERE {colonne}=?1 ORDER BY id"))?
        .query_map(params![nom], |r| r.get::<_, i64>(0))?
        .collect()
}

/// `P10.24-p` — une écriture qui doit toucher EXACTEMENT les lignes lues juste avant, dans la même transaction.
fn exactement(ecrites: usize, lues: usize) -> rusqlite::Result<()> {
    if ecrites == lues { Ok(()) } else { Err(rusqlite::Error::StatementChangedRows(ecrites)) }
}

/// `P10.24-p` — CE QUE LA SUPPRESSION FAIT DES OBJETS DU COMPTE, DANS SA TRANSACTION, ET CE QU'ELLE EN ATTESTE.
///
/// LE DÉFAUT, MESURÉ LE 2026-09-24 SUR LA FORME D'AVANT. `bob` supprimé puis recréé comme `viewer` : le nouveau `bob`
/// listait la requête enregistrée de l'ancien, son tableau de bord, sa vue, son panneau de bibliothèque et sa
/// playlist PRIVÉS — tous « modifiables » — et son INSTANTANÉ avec son jeton, capturé au rôle `admin` : des données
/// figées sans masque, servies à un `viewer` qui ne les aurait jamais vues. L'énoncé ne nommait ni les panneaux de
/// bibliothèque, ni les playlists, ni les instantanés.
///
/// LA DÉCISION, TABLE PAR TABLE. Recensement par NOM de colonne sur le schéma migré : seules celles-ci donnent une
/// autorité à un nom, avec `user_mfa` et `user_pref`, déjà purgées (`P10.24-c`). Toutes les autres ATTESTENT un
/// geste passé et ne se réécrivent pas — `created_by`, `updated_by`, `acked_by`, `author`, `actor`, `*_par`,
/// `archived_by`, `disposition_by`, `released_by`, `authorizer`, l'inventaire `acces_observe` — ou servent de filtre
/// sans rien octroyer (`incident.owner`, `incident.assignee` : tout dossier se lit par tout lecteur) :
///  * `dashboard`, `view`, `library_panel`, `playlist` : RÉATTRIBUÉS À L'AUTEUR DE LA SUPPRESSION. Ils peuvent être
///    communs et servir à d'autres (un panneau de bibliothèque rattaché ailleurs, une playlist sur un écran, une vue
///    qui regroupe des tableaux) : les purger détruirait le travail des autres. L'auteur est administrateur, et un
///    administrateur voit et modifie déjà chacun d'eux, privés compris : la réattribution n'ouvre rien à personne,
///    elle retire seulement l'objet au prochain homonyme. Leur visibilité ne change pas.
///  * `saved_query` : PURGÉES. Privées par construction — même un administrateur ne lit pas celles d'autrui —, elles
///    sont de la nature de `user_pref`, déjà purgée : les donner à l'auteur ouvrirait à un administrateur, par une
///    suppression, des notes qu'aucun administrateur ne lit.
///  * `dashboard_snapshot` : PURGÉS. Leur colonne est à la fois l'autorité (liste, jeton, suppression) et la
///    provenance affichée à qui lit le lien : la réattribuer ferait dire « capturé par » à qui ne l'a pas capturé.
///    Ce sont des données dérivées, figées au rôle d'un compte qui n'existe plus ; le tableau de bord reste, on
///    recapture.
/// Aucune désactivation : il faudrait une colonne, donc une migration. Rien n'est laissé au nom du compte supprimé.
///
/// LA TRACE : les identifiants de chaque objet réattribué ou purgé vont dans l'événement d'audit de la suppression
/// (source `plume-config`, non purgeable), leurs comptes dans la ligne du registre (chaînée) — l'ancien
/// propriétaire de chaque objet reste lisible là où rien ne s'efface.
struct ObjetsDuCompteSupprime {
    reattribues: Vec<(&'static str, Vec<i64>)>,
    purges: Vec<(&'static str, Vec<i64>)>,
}

impl ObjetsDuCompteSupprime {
    fn traiter(conn: &Connection, nom: &str, heritier: &str) -> rusqlite::Result<Self> {
        // Un héritier sans nom laisserait des objets privés SANS propriétaire, ce que rien n'écrit (`P11.20-n`) :
        // l'échec fait tomber toute la suppression.
        if heritier.is_empty() {
            return Err(rusqlite::Error::ToSqlConversionFailure("P10.24-p : auteur de la suppression sans nom, aucun héritier pour ses objets".into()));
        }
        let mut purges = Vec::new();
        for (table, colonne) in OBJETS_PURGES_AVEC_LE_COMPTE {
            let ids = identifiants_au_nom(conn, table, colonne, nom)?;
            exactement(conn.execute(&format!("DELETE FROM {table} WHERE {colonne}=?1"), params![nom])?, ids.len())?;
            purges.push((table, ids));
        }
        let mut reattribues = Vec::new();
        for table in OBJETS_REATTRIBUES_A_L_AUTEUR {
            let ids = identifiants_au_nom(conn, table, "owner", nom)?;
            exactement(conn.execute(&format!("UPDATE {table} SET owner=?1 WHERE owner=?2"), params![heritier, nom])?, ids.len())?;
            reattribues.push((table, ids));
        }
        Ok(Self { reattribues, purges })
    }

    fn en_json(liste: &[(&'static str, Vec<i64>)]) -> Value {
        Value::Object(liste.iter().map(|(table, ids)| (table.to_string(), json!(ids))).collect())
    }

    fn en_phrase(liste: &[(&'static str, Vec<i64>)]) -> String {
        liste.iter().map(|(table, ids)| format!("{table} {}", ids.len())).collect::<Vec<_>>().join(", ")
    }
}

/// `P10.24-n` / `P10.24-s` — LA BASE DE LA REQUÊTE PORTE-T-ELLE LE COMPTE DE L'ADMINISTRATEUR DE L'ASSISTANT ? Mode 0, et
/// mode multi-tenant sans plan de contrôle : la poignée de la requête EST `st.db`. `P10.24-e` — avec un plan de contrôle,
/// la poignée du tenant `default` est une connexion DISTINCTE (`TenantDbManager::ready`), au fichier de `st.db` : la
/// comparaison des poignées ne la reconnaissait jamais, et les deux refus ne jouaient sur aucun tenant. Le tenant
/// `default` s'y reconnaît par son nom ; un homonyme dans un autre tenant n'est toujours pas cette crédence.
fn la_base_porte_le_compte_de_l_assistant(st: &AppState, au: &AuthUser) -> bool {
    Arc::ptr_eq(&req_db(st, au), &st.db) || (st.tenants.control.is_some() && au.tenant == "default")
}

/// `P10.24-e` — `POST /api/users/{id}` avec un mot de passe, quand l'identité vit dans le plan de contrôle (mode
/// multi-tenant) : la connexion lit le compte de la PLATEFORME, jamais la ligne du tenant.
pub(crate) const CAUSE_MOT_DE_PASSE_NON_POSE_IDENTITE_DE_PLATEFORME: &str = "MOT DE PASSE NON POSÉ, LES COMPTES SONT \
     CEUX DE LA PLATEFORME : en mode multi-tenant, la connexion lit le compte de la plateforme (plan de contrôle), \
     jamais la ligne de ce tenant — un mot de passe posé ici ne serait lu par aucune connexion et ne révoquerait aucune \
     session. L'accès d'un compte à ce tenant se retire par ses droits (`/api/tenants/{id}/grants`). Rien n'est écrit, \
     pas même le rôle demandé dans le même corps ; aucun mot de passe actuel n'est examiné ni compté.";

/// `P10.24-e` — `POST /api/users/{id}` avec un rôle, dans un tenant autre que `default`, quand l'identité vit dans le
/// plan de contrôle : le rôle d'un compte dans un tenant est celui de son droit, jamais celui de la ligne.
pub(crate) const CAUSE_ROLE_NON_CHANGE_IDENTITE_DE_PLATEFORME: &str = "RÔLE NON CHANGÉ, LES DROITS SONT CEUX DE LA \
     PLATEFORME : en mode multi-tenant, le rôle d'un compte dans ce tenant est celui de son droit (plan de contrôle ou \
     groupes du SSO), jamais celui de la ligne de ce tenant — un rôle posé ici ne serait lu par aucune résolution, il \
     n'accorderait ni ne retirerait aucun accès. Le rôle d'un compte dans ce tenant se change par ses droits \
     (`/api/tenants/{id}/grants`). Rien n'est écrit ni inscrit, aucun secret des gestes n'est examiné.";

/// `P10.24-e` — `POST /api/users/{id}` avec un rôle, dans le tenant `default`, quand l'identité vit dans le plan de
/// contrôle et que le changement ne touche aucun des deux faits que le démarrage lit dans cette base
/// (`refus_du_role_d_une_ligne_de_default_sans_effet`). Même famille que `CAUSE_ROLE_NON_CHANGE_IDENTITE_DE_PLATEFORME`,
/// phrase distincte : la base de `default` est lue au démarrage, et certains changements y ont un effet.
pub(crate) const CAUSE_ROLE_NON_CHANGE_LIGNE_DE_DEFAULT_SANS_EFFET: &str = "RÔLE NON CHANGÉ, LES DROITS SONT CEUX DE LA \
     PLATEFORME : en mode multi-tenant, le rôle d'un compte dans le tenant `default` est celui de son droit (plan de \
     contrôle ou groupes du SSO) : aucune résolution de droit ne lit le rôle de la ligne de ce tenant, seul le \
     démarrage le lit, pour deux faits : l'administrateur de l'assistant est-il administrateur, et reste-t-il un \
     administrateur. Ce changement ne touche ni l'un ni l'autre : il n'accorderait ni ne retirerait aucun accès. Le rôle \
     d'un compte dans ce tenant se change par ses droits (`/api/tenants/{id}/grants`). Rien n'est écrit ni inscrit, \
     aucun secret des gestes n'est examiné.";

/// `P10.24-e` — les deux faits du démarrage qui donnent un effet au rôle d'une ligne de `default` sous un plan de
/// contrôle n'ont pas pu être lus : ni effet ni absence d'effet n'est affirmé.
pub(crate) const CAUSE_COMPTE_NON_MODIFIE_EFFET_DU_ROLE_NON_ETABLI: &str = "COMPTE NON MODIFIÉ, EFFET DU RÔLE NON \
     ÉTABLI : la base du tenant `default` n'a pas pu lire l'administrateur de l'assistant ni compter ses \
     administrateurs (lecture refusée ou table illisible) — on ne sait pas si ce changement de rôle serait lu au \
     démarrage, et rien n'est changé : ni son rôle, aucun secret des gestes n'est examiné, rien n'est attesté. \
     Réessayez ; si le refus persiste, la base est illisible ou verrouillée.";

/// `P10.24-e` — L'ÉNONCÉ UNIQUE des deux faits du démarrage (`server::lire_l_etat_d_administration`) : le nom de
/// l'administrateur de l'assistant (`meta.admin_user`, NULL s'il n'y en a pas) et le nombre de lignes `admin`. Deux
/// sous-requêtes scalaires : une ligne toujours, un seul échec possible.
pub(crate) const ENONCE_DES_FAITS_DU_DEMARRAGE: &str =
    "SELECT (SELECT value FROM meta WHERE key='admin_user'), (SELECT COUNT(*) FROM user WHERE role='admin')";

/// `P10.24-e` — LE RÔLE D'UNE LIGNE DU TENANT `default` SOUS UN PLAN DE CONTRÔLE N'A D'EFFET QUE PAR LE DÉMARRAGE.
/// Le droit effectif est celui du `grant` (`rbac::resolve_tenant_access`) ; la base de `default` est lue au démarrage
/// par `server::lire_l_etat_d_administration`, qui n'y regarde que deux faits : la ligne de l'administrateur de
/// l'assistant est-elle `admin` (il est rechargé ou non), et existe-t-il au moins une ligne `admin` (l'installation se
/// rouvre à zéro, sans assistant ni mot de passe de configuration). Un changement a donc un effet SEULEMENT s'il fait
/// passer la ligne de `admin` à un autre rôle ou l'inverse, ET que la ligne est celle de l'administrateur de
/// l'assistant (nommée par `st.admin` ou par `meta.admin_user`) ou qu'aucune ligne n'est `admin` (une promotion ferme
/// alors qu'elle reste fermée au démarrage ; une rétrogradation qui la rouvrirait a reçu le refus anti-verrouillage). Tout autre
/// changement est refusé `409` (`CAUSE_ROLE_NON_CHANGE_LIGNE_DE_DEFAULT_SANS_EFFET`) : il était servi `204` sans effet sur
/// le droit. Appelée sous le verrou de la base, après la lecture de la cible, la validation du rôle et
/// l'anti-verrouillage, avant le secret des gestes. `None` : le changement est admis.
fn refus_du_role_d_une_ligne_de_default_sans_effet(st: &AppState, conn: &Connection, id: i64, tname: &str, trole: &str, role: &str) -> Option<Response> {
    if st.tenants.control.is_none() {
        // Sans plan de contrôle (mode 0, mode multi-tenant dégradé), la ligne EST le compte qui se connecte.
        return None;
    }
    if (trole == "admin") == (role == "admin") {
        return Some(err_json(StatusCode::CONFLICT, CAUSE_ROLE_NON_CHANGE_LIGNE_DE_DEFAULT_SANS_EFFET));
    }
    if st.admin.lock().as_ref().is_some_and(|(nom, _)| nom == tname) {
        return None;
    }
    let lu = conn.query_row(ENONCE_DES_FAITS_DU_DEMARRAGE, [], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?)));
    let (assistant, admins) = match lu {
        Ok(faits) => faits,
        Err(e) => {
            eprintln!("[comptes] WARN modification du compte {id} refusée : l'effet de son rôle n'a pas pu être établi ({e})");
            return Some(err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_MODIFIE_EFFET_DU_ROLE_NON_ETABLI));
        }
    };
    if assistant.as_deref() == Some(tname) || admins == 0 {
        return None;
    }
    Some(err_json(StatusCode::CONFLICT, CAUSE_ROLE_NON_CHANGE_LIGNE_DE_DEFAULT_SANS_EFFET))
}

/// `P10.24-e` — `POST /api/users` quand l'identité vit dans le plan de contrôle (mode multi-tenant) : un compte s'y
/// crée sur la plateforme et entre dans un tenant par un droit.
pub(crate) const CAUSE_COMPTE_NON_CREE_IDENTITE_DE_PLATEFORME: &str = "COMPTE NON CRÉÉ, LES COMPTES SONT CEUX DE LA \
     PLATEFORME : en mode multi-tenant, la connexion lit le compte de la plateforme (plan de contrôle), jamais une \
     ligne de ce tenant — un compte créé ici ne se connecterait pas, et son mot de passe ne serait lu par personne. \
     Un compte entre dans ce tenant par un droit (`/api/tenants/{id}/grants`). Rien n'est écrit ni inscrit, aucun \
     secret des gestes n'est examiné.";

pub(crate) async fn user_delete(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    // `P10.24-n` — la base visée est-elle celle qui porte le compte de l'assistant ? Toujours en mode 0 ; en mode
    // multi-tenant, seulement pour le tenant `default` (un homonyme dans un autre tenant n'est pas cette crédence).
    let base_de_l_assistant = la_base_porte_le_compte_de_l_assistant(&st, &au);
    crate::req_conn!(st, au, conn);
    // `P10.20-b` (rang quatre) — la cible NON LUE n'est pas un compte « introuvable » (la forme d'avant, `.ok()`, le
    // disait) : absence établie = le 404 d'avant, lecture ratée = 503 nommé, l'erreur du moteur au journal seulement.
    let lu = conn
        .query_row("SELECT name,role FROM user WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional();
    let target: Option<(String, String)> = match lu {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[comptes] WARN suppression du compte {id} refusée : le compte visé n'a pas pu être lu ({e})");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_SUPPRIME_CIBLE_NON_LUE);
        }
    };
    let Some((tname, trole)) = target else {
        return (StatusCode::NOT_FOUND, "compte introuvable").into_response();
    };
    if tname == au.name {
        return (StatusCode::BAD_REQUEST, "impossible de supprimer son propre compte").into_response();
    }
    // `P10.24-n` — LE COMPTE DE L'ADMINISTRATEUR DE L'ASSISTANT N'EST PAS UN COMPTE COMME LES AUTRES. Mesuré le
    // 2026-09-24 sur la forme d'avant : l'administrateur `wiz` posé par l'assistant, puis réinitialisé ET rétrogradé
    // `viewer` par un autre administrateur (son mot de passe d'installation refusé, 401) ; supprimé (204) — et ce
    // mot de passe d'installation se reconnectait (200), en ADMINISTRATEUR, session résolue `admin`, Basic aussi :
    // `authenticate` et la résolution de session retombent, pour un nom absent de `user`, sur `st.admin`, la
    // crédence en mémoire posée à l'installation ou au dernier `/api/password`, que ni la réinitialisation ni la
    // rétrogradation ne touchent. Et au redémarrage (LU, `server/mod.rs`) : `meta.admin_user` nomme un compte
    // absent, l'administrateur de l'assistant n'est pas rechargé, et sans mot de passe de configuration le démon
    // repart en MODE INSTALLATION — toute l'API refusée à tous, administrateurs compris.
    // POURQUOI REFUSER PLUTÔT QUE RETIRER LA CRÉDENCE AVEC LE COMPTE : l'état « installé » du démon EST cette crédence
    // (`auth_guard`, `setup_status`, `setup_post`). La retirer met l'installation en mode installation SUR-LE-CHAMP,
    // avec aucun jeton d'installation (il n'est frappé qu'au démarrage) : plus personne n'entre, puis au redémarrage
    // l'installation appartient au porteur du jeton. C'est l'installation sans administrateur que l'anti-
    // verrouillage ci-dessous interdit pour le DERNIER administrateur ; ce refus en est le pendant pour le compte
    // dont dépend l'état installé, jugé par NOM (une rétrogradation préalable ne le contourne pas). Le retrait d'accès reste possible : la
    // réinitialisation du mot de passe par un autre administrateur, qui révoque ses sessions (`P10.23-l`) ; sous un plan
    // de contrôle, où ce geste est refusé (`P10.24-e`), le retrait de ses droits de tenant.
    let compte_de_l_assistant = st.admin.lock().as_ref().is_some_and(|(nom, _)| *nom == tname);
    if base_de_l_assistant && compte_de_l_assistant {
        // `P10.24-e` — sous un plan de contrôle, le remède du mode 0 est impossible : la cause dit celui qui tient.
        if remede_du_plan_de_controle(&st) {
            return err_json(StatusCode::BAD_REQUEST, CAUSE_COMPTE_DE_L_ASSISTANT_NON_SUPPRIMABLE_SOUS_PLAN_DE_CONTROLE);
        }
        return err_json(StatusCode::BAD_REQUEST, CAUSE_COMPTE_DE_L_ASSISTANT_NON_SUPPRIMABLE);
    }
    if trole == "admin" {
        // `P10.20-b` (rang quatre) — « dernier administrateur » ne s'affirme que sur un compte LU : la forme d'avant
        // (`.unwrap_or(0)`) le servait sur une lecture qui n'avait pas eu lieu. Lecture ratée = 503 nommé, rien d'écrit.
        let compte = conn.query_row("SELECT COUNT(*) FROM user WHERE role='admin'", [], |r| r.get::<_, i64>(0));
        let admins: i64 = match compte {
            Ok(n) => n,
            Err(e) => {
                eprintln!("[comptes] WARN suppression du compte '{tname}' refusée : les administrateurs n'ont pas pu être comptés ({e})");
                return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_SUPPRIME_ADMINISTRATEURS_NON_COMPTES);
            }
        };
        if admins <= 1 {
            return (StatusCode::BAD_REQUEST, "dernier administrateur — suppression refusée").into_response();
        }
    }
    // AUDIT D'IDENTITÉ : suppression de compte = mutation d'identité -> AUDIT fail-closed transactionnel. Supprimer un
    // ADMIN = sévérité 4. Rien n'est purgé sans trace (source=plume-config, non-purgeable).
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "comptes", "suppression d'un compte", CAUSE_COMPTE_NON_SUPPRIME_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let sev = if trole == "admin" { 4 } else { 3 };
    // `P10.24-w` — la transaction rend le compte rendu de la suppression : champ de son audit ET corps de sa réponse,
    // le même objet (ce que la réponse dit est ce que l'audit atteste).
    let outcome: rusqlite::Result<Value> = (|| {
        conn.execute("DELETE FROM user WHERE id=?1", params![id])?;
        // `P10.24-c` — CE QUI EST LIÉ AU NOM PART AVEC LE COMPTE, ET SES JETONS AVEC LUI. Mesuré le 2026-09-24 sur la
        // forme d'avant : après cette suppression puis la création d'un homonyme, la session frappée AVANT résolvait
        // l'identité du NOUVEAU compte (son époque, restée à zéro, était celle du jeton), le ticket MFA d'avant
        // ouvrait une session avec un code de l'ANCIENNE graine, et la connexion du nouveau titulaire était arrêtée
        // au second facteur de l'ancien — `user_mfa` et `user_pref` survivaient. L'époque du compte AVANCE (sa clé
        // `meta` survit à la ligne : un homonyme repart au-delà de tout jeton frappé pour l'ancien), la graine et les
        // codes de secours sont retirés, les préférences aussi — DANS cette transaction : pas de compte supprimé dont
        // les jetons vaudraient encore pour son homonyme, ni de purge sans suppression.
        let seconds_facteurs_retires = conn.execute("DELETE FROM user_mfa WHERE user=?1", params![tname])?;
        conn.execute("DELETE FROM user_pref WHERE user=?1", params![tname])?;
        // `P10.22-y` — LE FREIN DU SECOND FACTEUR DU COMPTE, DANS CETTE TRANSACTION : il vit en base (ligne `setting`),
        // il part avec le compte ou pas du tout (`P10.24-o` l'effaçait en mémoire APRÈS le commit).
        crate::handlers::frein_du_second_facteur::oublier_dans_la_transaction(&conn, &tname)?;
        // `P10.24-p` — ses objets, dans CETTE transaction : purgés ou réattribués à l'auteur, et attestés ci-dessous.
        let objets = ObjetsDuCompteSupprime::traiter(&conn, &tname, &au.name)?;
        // `P10.24-w` — les jetons qu'il a frappés, dans CETTE transaction : révoqués ou conservés selon la décision
        // écrite dans `handlers/tokens.rs` (`DECISION_SUR_LES_JETONS_DU_COMPTE_SUPPRIME`), et nommés ci-dessous.
        let jetons = crate::handlers::tokens::JetonsDuCompteSupprime::traiter(&conn, &tname)?;
        // `P10.24-e` — avec un plan de contrôle, une ligne de tenant ne porte aucune session (l'identité est celle de la
        // plateforme, `state::lookup_basic_ident_lu`) : avancer `session_epoch:<nom>` dans la base du tenant `default`
        // révoquait le compte de PLATEFORME homonyme, qui n'est pas celui qu'on supprime. Sans plan de contrôle (mode 0,
        // et mode multi-tenant dégradé), la ligne EST le compte qui se connecte : son époque avance.
        if st.tenants.control.is_none() {
            avancer_l_epoque_du_compte(&conn, &tname)?;
        }
        let compte_rendu = json!({
            "action": "config.user.delete", "kind": "user", "target": tname, "role": trole, "actor": au.name,
            "second_facteur_retire": seconds_facteurs_retires > 0,
            "objets_reattribues_a": au.name,
            "objets_reattribues": ObjetsDuCompteSupprime::en_json(&objets.reattribues),
            "objets_purges": ObjetsDuCompteSupprime::en_json(&objets.purges),
            "jetons": jetons.en_json(),
        });
        audit_config_change(
            &conn, "config.user.delete",
            &format!(
                "compte '{tname}' (rôle {trole}) supprimé par {} ; objets réattribués à {} : {} ; purgés : {} ; {}",
                au.name,
                au.name,
                ObjetsDuCompteSupprime::en_phrase(&objets.reattribues),
                ObjetsDuCompteSupprime::en_phrase(&objets.purges),
                jetons.en_phrase(),
            ),
            sev,
            &format!("compte utilisateur '{tname}' supprimé (rôle {trole}) par {}", au.name),
            &compte_rendu.to_string(),
        )?;
        Ok(compte_rendu)
    })();
    match outcome {
        Ok(compte_rendu) => {
            // `P10.24-x` — un `COMMIT` refusé n'est pas une suppression : 503 nommé, et la mémoire n'oublie rien.
            if let Err(e) = valider_la_transaction(&conn) {
                eprintln!("[comptes] WARN suppression du compte '{tname}' NON validée : {e}");
                return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_SUPPRIME_COMMIT_REFUSE);
            }
            st.auth_cache.lock().clear(); // invalide les creds en cache du compte supprimé
            // `P10.24-o` — ce que la mémoire tient par NOM pour ce compte part avec lui, APRÈS le commit VALIDÉ : le
            // compteur d'échecs de la connexion (toutes adresses). Un homonyme recréé repart de zéro ; une suppression
            // refusée (ci-dessus comme ci-dessous) ne touche à rien. `P10.22-y` — le frein du second facteur, lui, vit
            // en base : il est parti DANS la transaction validée ci-dessus.
            oublier_les_echecs_du_compte_supprime(&st, &tname);
            // `P10.24-w` — 200 et le compte rendu (il rendait 204, sans corps : rien ne disait ce que la suppression
            // avait fait des objets ni des jetons du compte).
            Json(compte_rendu).into_response()
        }
        Err(e) => { let _ = conn.execute_batch("ROLLBACK"); servir_l_echec_de_la_transaction_d_audit("[comptes]", &format!("suppression du compte '{tname}'"), &e) }
    }
}

// MAJ d'un compte (admin only via auth_guard) : rôle et/ou reset du mot de passe.
//
// `P10.24-a` — SON PROPRE MOT DE PASSE SE CHANGE PAR LE MOT DE PASSE ACTUEL, PAS PAR LA SESSION. Mesuré le 2026-09-24
// sur la forme d'avant : sous la seule session de `adm`, `{password}` sur son propre identifiant rendait 204, et
// `{password, current: <faux>}` aussi (`current` n'était pas lu) — la prise de compte que `P10.23-m` a fermée sur
// `/api/password` restait ouverte ici, et le titulaire, dont les sessions tombent avec le changement, était mis
// dehors. Quand la cible EST l'appelant et que le corps change le mot de passe, `current` est jugé par le jugement
// partagé avec `/api/password` (`juger_le_mot_de_passe_actuel`) : même preuve, même verrou (compte, adresse) que la
// connexion, mêmes refus nommés. Un compte SANS mot de passe local (fédéré) ne s'en pose pas un sur la foi de sa
// session — une session fédérée volée devenait sinon un mot de passe local, hors de portée de l'annuaire qui la
// révoque ; un AUTRE administrateur peut le poser.
//
// LE GESTE D'ADMINISTRATION SUR UN AUTRE COMPTE RESTE, SANS LE MOT DE PASSE DE SON AUTEUR. C'est son objet : le
// titulaire a oublié le sien, ou il faut lui retirer l'accès. Ce qui le borne : il est attesté au registre et au SIEM
// sous le nom de son auteur (sévérité 4, alertable, règle d'auto-détection des mutations d'identité), et le compte
// VISÉ perd ses sessions et ses tickets (`P10.23-l`). Le mot de passe de l'AUTEUR n'y est pas exigé : un
// administrateur servi par un SSO d'en-têtes n'en a pas, et la même persistance s'obtient par d'autres gestes
// d'administration (créer ou promouvoir un administrateur, frapper un jeton) — une preuve récente se décide pour eux
// tous à la fois, pas pour l'un d'eux.
pub(crate) async fn user_update(
    State(st): State<AppState>,
    secret_des_gestes: crate::secret_des_gestes::SecretDesGestesPresente,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Extension(au): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(b): Json<Value>,
) -> Response {
    let new_pw = b.get("password").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty());
    let new_role = b.get("role").and_then(|v| v.as_str());
    // `P10.24-e` — L'IDENTITÉ VIT DANS LE PLAN DE CONTRÔLE : aucun mot de passe d'une ligne de tenant n'est posé, et aucun
    // mot de passe actuel n'est jugé. Voir `CAUSE_MOT_DE_PASSE_NON_POSE_IDENTITE_DE_PLATEFORME`. Jugé AVANT toute lecture :
    // le corps entier est refusé (rôle compris), rien n'est écrit, compté ni inscrit.
    if new_pw.is_some() && st.tenants.control.is_some() {
        return err_json(StatusCode::CONFLICT, CAUSE_MOT_DE_PASSE_NON_POSE_IDENTITE_DE_PLATEFORME);
    }
    // `P10.24-e` — LE RÔLE D'UNE LIGNE DE TENANT N'EST LU PAR AUCUNE RÉSOLUTION SOUS UN PLAN DE CONTRÔLE : le rôle effectif
    // d'un compte dans un tenant est celui de son droit (`rbac::resolve_tenant_access` -> `grant_role_for` : groupes du
    // SSO ou table `grant` du plan), et la session du mode multi-tenant lit le compte de la plateforme
    // (`session::compte_live` -> `state::lookup_basic_ident_lu`). Rétrograder la ligne était servi `204` : l'administrateur
    // croyait avoir retiré un droit que rien ne touchait. Refus nommé, de la famille du mot de passe, jugé au même point
    // (avant toute lecture : ni le `404` d'une cible absente ni le `400` d'un rôle invalide, ni secret des gestes examiné).
    // LE TENANT `default` EST JUGÉ À PART, LIGNE PAR LIGNE, APRÈS LA LECTURE : sa base est celle du démarrage, et
    // `server::lire_l_etat_d_administration` y lit deux faits qui donnent un effet à certains changements de rôle
    // (`refus_du_role_d_une_ligne_de_default_sans_effet`, plus bas : tout autre changement y est refusé `409`). Sans plan
    // de contrôle, l'identité est la base unique : admis. Un corps SANS rôle (ni mot de passe) n'est pas concerné : il
    // garde la lecture (le `404` d'une cible absente) et son `204` sans effet.
    if new_role.is_some() && st.tenants.control.is_some() && au.tenant != "default" {
        return err_json(StatusCode::CONFLICT, CAUSE_ROLE_NON_CHANGE_IDENTITE_DE_PLATEFORME);
    }
    // `P10.24-s` — même borne que le refus de suppression de `P10.24-n` : la base qui porte le compte de l'assistant.
    let base_de_l_assistant = la_base_porte_le_compte_de_l_assistant(&st, &au);
    // LECTURE ET VALIDATION sous le verrou de la base, RELÂCHÉ avant la preuve : en mode 0 la base de la requête est
    // celle que la preuve relit (`prouver_le_premier_facteur` la verrouille à son tour).
    let (tname, trole, role_change) = {
        crate::req_conn!(st, au, conn);
        // `P10.20-b` (rang quatre) — la cible NON LUE n'est pas un compte « introuvable » : absence établie = le 404
        // d'avant, lecture ratée = 503 nommé, avant toute preuve ou écriture.
        let lu = conn
            .query_row("SELECT name,role FROM user WHERE id=?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional();
        let target: Option<(String, String)> = match lu {
            Ok(t) => t,
            Err(e) => {
                eprintln!("[comptes] WARN modification du compte {id} refusée : le compte visé n'a pas pu être lu ({e})");
                return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_MODIFIE_CIBLE_NON_LUE);
            }
        };
        let Some((tname, trole)) = target else { return (StatusCode::NOT_FOUND, "compte introuvable").into_response(); };
        // VALIDATION AVANT toute écriture (rôle valide, anti-lockout, longueur mdp) — inchangé, mais hors transaction.
        let role_change: Option<&str> = if let Some(nr) = new_role {
            let role = match nr { "admin" => "admin", "editor" => "editor", "viewer" => "viewer", _ => return (StatusCode::BAD_REQUEST, "rôle invalide (admin|editor|viewer)").into_response() };
            // `P10.24-s` — LE COMPTE DE L'ADMINISTRATEUR DE L'ASSISTANT NE SE RÉTROGRADE PAS. Voir
            // `CAUSE_COMPTE_DE_L_ASSISTANT_NON_RETROGRADABLE`. Jugé par NOM, sur la base qui porte ce compte, avant la
            // preuve du mot de passe (un corps refusé n'engage aucun essai). La promotion vers `admin` reste permise :
            // elle répare un compte d'assistant rétrogradé avant ce refus.
            if role != "admin" && base_de_l_assistant && st.admin.lock().as_ref().is_some_and(|(nom, _)| *nom == tname) {
                if remede_du_plan_de_controle(&st) {
                    return err_json(StatusCode::BAD_REQUEST, CAUSE_COMPTE_DE_L_ASSISTANT_NON_RETROGRADABLE_SOUS_PLAN_DE_CONTROLE);
                }
                return err_json(StatusCode::BAD_REQUEST, CAUSE_COMPTE_DE_L_ASSISTANT_NON_RETROGRADABLE);
            }
            // anti-lockout : ne pas rétrograder le DERNIER admin. `P10.21-r` — lecture ANTICIPÉE (avant la preuve du
            // mot de passe : un corps refusé n'engage aucun essai) ; elle ne fait plus foi : le verrou est relâché
            // ensuite, et c'est la relecture DANS la transaction de l'écriture qui décide (plus bas).
            // `P10.20-b` (rang quatre) — la lecture anticipée ratée n'affirme plus « dernier administrateur » (la forme
            // d'avant, `.unwrap_or(0)`, le servait) : 503 nommé, aucun essai du mot de passe engagé, rien d'écrit.
            if trole == "admin" && role != "admin" {
                let compte = conn.query_row("SELECT COUNT(*) FROM user WHERE role='admin'", [], |r| r.get::<_, i64>(0));
                let admins: i64 = match compte {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("[comptes] WARN rétrogradation du compte '{tname}' refusée : les administrateurs n'ont pas pu être comptés ({e})");
                        return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_MODIFIE_ADMINISTRATEURS_NON_COMPTES);
                    }
                };
                if admins <= 1 { return (StatusCode::BAD_REQUEST, "dernier administrateur — rétrogradation refusée").into_response(); }
            }
            // `P10.24-e` — sous un plan de contrôle, le tenant `default` (les autres ont reçu leur `409` avant toute
            // lecture) : un changement sans effet au démarrage est refusé, avant le secret des gestes.
            if let Some(refus) = refus_du_role_d_une_ligne_de_default_sans_effet(&st, &conn, id, &tname, &trole, role) {
                return refus;
            }
            Some(role)
        } else { None };
        if let Some(pw) = new_pw {
            if pw.chars().count() < PASSWORD_MIN_CHARS { return (StatusCode::BAD_REQUEST, format!("mot de passe trop court (≥ {PASSWORD_MIN_CHARS} caractères)")).into_response(); } // POLITIQUE MDP (item 3) — reset admin uniquement
        }
        (tname, trole, role_change)
    };
    let son_propre_compte = tname == au.name;
    // `P10.24-m` — PROMOUVOIR UN ADMINISTRATEUR, OU POSER LE MOT DE PASSE D'UN AUTRE COMPTE, POSE UN ACCÈS QUI SURVIT À
    // LA SESSION : le secret des gestes, jugé après la validation et avant toute écriture. Rétrograder n'ouvre rien ;
    // changer son propre mot de passe se prouve par le mot de passe actuel (`P10.24-a`), pas par ce secret.
    let promotion = role_change == Some("admin") && trole != "admin";
    let mot_de_passe_d_autrui = new_pw.is_some() && !son_propre_compte;
    if promotion || mot_de_passe_d_autrui {
        let geste = match (promotion, mot_de_passe_d_autrui) {
            (true, true) => format!("promotion en administrateur et réinitialisation du mot de passe du compte '{tname}'"),
            (true, false) => format!("promotion en administrateur du compte '{tname}'"),
            _ => format!("réinitialisation du mot de passe du compte '{tname}'"),
        };
        if let Err(refus) = crate::secret_des_gestes::exiger_le_secret_des_gestes(&st, &secret_des_gestes, &au.name, &geste) {
            return refus;
        }
    }
    // `P10.24-a` — jugé APRÈS la validation, comme `/api/password` : un corps irrecevable n'engage aucun essai du mot
    // de passe actuel. Un refus n'écrit RIEN, pas même le rôle demandé dans le même corps.
    if new_pw.is_some() && son_propre_compte {
        if let Err(refus) = juger_le_mot_de_passe_actuel(
            &st,
            &tname,
            &peer.ip().to_string(),
            b.str_field("current"),
            CAUSE_SON_PROPRE_COMPTE_SANS_MOT_DE_PASSE_LOCAL,
            &format!("réinitialisation du mot de passe de son propre compte '{tname}' refusée : mot de passe actuel refusé"),
        ) {
            return refus;
        }
    }
    // `P10.21-r` — LA FENÊTRE : le verrou est relâché depuis les lectures ci-dessus (pour la preuve). Un témoin de course
    // y fait jouer le geste concurrent ; l'anti-verrouillage relu DANS la transaction ci-dessous le rend inoffensif.
    crate::handlers::transaction_validee::point_de_course(st.db_path.as_str());
    crate::req_conn!(st, au, conn);
    // AUDIT D'IDENTITÉ : changement de rôle ET/OU reset mdp = mutations d'identité -> AUDIT fail-closed transactionnel
    // (un audit PAR type de changement : role_change / password_reset). Un reset mdp ou une escalade vers admin
    // = sévérité 4 (HIGH, alertable). Le nouveau hash n'est JAMAIS mis dans l'audit.
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "comptes", "modification d'un compte", CAUSE_COMPTE_NON_MODIFIE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    // `P10.24-a` — le verrou relâché pour la preuve, les écritures visent le compte LU ET JUGÉ (identifiant ET nom) :
    // un identifiant réattribué entre-temps ne reçoit pas un mot de passe prouvé pour un autre compte.
    let une_ligne = |ecrites: usize| if ecrites == 1 { Ok(()) } else { Err(rusqlite::Error::StatementChangedRows(ecrites)) };
    // `P10.21-r` — `Ok(false)` : l'anti-verrouillage, relu dans la transaction, refuse la rétrogradation (rien d'écrit).
    let outcome: rusqlite::Result<bool> = (|| {
        if let Some(role) = role_change {
            // `P10.21-r` — L'ANTI-VERROUILLAGE QUI FAIT FOI : relu ICI, dans la transaction de l'écriture, sous le verrou
            // tenu jusqu'au `COMMIT`. MESURÉ le 2026-09-25 sur la forme d'avant (témoins `mpra_`) : `adm` rétrograde
            // `adm2` pendant que `adm2` rétrograde `adm`, seuls administrateurs — les deux lectures anticipées disaient
            // « deux », les deux gestes rendaient 204, et il ne restait AUCUN administrateur.
            if trole == "admin" && role != "admin" {
                let admins: i64 = conn.query_row("SELECT COUNT(*) FROM user WHERE role='admin'", [], |r| r.get(0))?;
                if admins <= 1 {
                    return Ok(false);
                }
            }
            une_ligne(conn.execute("UPDATE user SET role=?1 WHERE id=?2 AND name=?3", params![role, id, tname])?)?;
            let sev = if role == "admin" || trole == "admin" { 4 } else { 3 };
            audit_config_change(
                &conn, "config.user.role_change",
                &format!("compte '{tname}' : rôle {trole} -> {role} par {}", au.name), sev,
                &format!("rôle du compte '{tname}' modifié ({trole} -> {role}) par {}", au.name),
                &json!({ "action": "config.user.role_change", "kind": "user", "target": tname, "from": trole, "to": role, "actor": au.name }).to_string(),
            )?;
        }
        if let Some(pw) = new_pw {
            une_ligne(conn.execute("UPDATE user SET hash=?1 WHERE id=?2 AND name=?3", params![hash_pw(pw), id, tname])?)?;
            // `P10.23-l` — LA RÉINITIALISATION RÉVOQUE LES SESSIONS ET LES TICKETS MFA DU SEUL COMPTE RÉINITIALISÉ.
            // Mesuré le 2026-09-24 sur la forme d'avant : après ce 204, la session d'avant du compte résolvait
            // encore son identité, et un ticket MFA émis avant ouvrait encore une session — l'époque de session est
            // GLOBALE et ce chemin ne la touchait pas (l'avancer déconnecterait tous les comptes). L'époque du
            // COMPTE avance DANS cette transaction : pas de mot de passe réinitialisé sans ses jetons d'avant
            // révoqués, ni l'inverse.
            avancer_l_epoque_du_compte(&conn, &tname)?;
            // `P10.24-a` — l'attestation dit si c'est le titulaire (mot de passe actuel prouvé) ou un autre.
            let par_qui = if son_propre_compte { " (son propre compte, mot de passe actuel prouvé)" } else { "" };
            audit_config_change(
                &conn, "config.user.password_reset",
                &format!("mot de passe du compte '{tname}' réinitialisé par {}{par_qui}", au.name), 4,
                &format!("mot de passe du compte '{tname}' (rôle {trole}) réinitialisé par {}{par_qui}", au.name),
                &json!({
                    "action": "config.user.password_reset", "kind": "user", "target": tname, "actor": au.name,
                    "mot_de_passe_actuel_prouve": son_propre_compte,
                })
                .to_string(),
            )?;
        }
        Ok(true)
    })();
    match outcome {
        Ok(false) => {
            let _ = conn.execute_batch("ROLLBACK");
            (StatusCode::BAD_REQUEST, "dernier administrateur — rétrogradation refusée").into_response()
        }
        Ok(true) => {
            // `P10.24-x` — un `COMMIT` refusé ne change ni le rôle ni le mot de passe : 503 nommé.
            if let Err(e) = valider_la_transaction(&conn) {
                eprintln!("[comptes] WARN modification du compte '{tname}' NON validée : {e}");
                return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_COMPTE_NON_MODIFIE_COMMIT_REFUSE);
            }
            st.auth_cache.lock().clear(); // invalide le cache d'auth (rôle/mdp changés)
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => { let _ = conn.execute_batch("ROLLBACK"); servir_l_echec_de_la_transaction_d_audit("[comptes]", &format!("modification du compte '{tname}'"), &e) }
    }
}

// ---------- LOOKUP : tables d'enrichissement (admin only via auth_guard) ----------
// NOYAU FONCTIONNEL : table + endpoint admin minimal + op GXQL `lookup`. L'UI de GESTION (formulaire
// d'upload CSV/JSON, édition, aperçu) est un SUIVI ULTÉRIEUR — ici seul l'endpoint REST est exposé.

/// Convertit une valeur JSON scalaire en chaîne exploitable comme clé/valeur de lookup. String -> telle
/// quelle ; nombre/bool -> représentation textuelle ; null/objet/array -> None (clé inexploitable).
pub(crate) fn value_to_lookup_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Transforme les lignes d'upload `[{...}]` en paires (key, val_json) + l'ensemble ordonné des colonnes
/// de sortie. PURE (testable sans DB). Pour chaque ligne : la valeur de `key_field` devient la CLÉ ;
/// les AUTRES paires (clé passant `soql_ident_ok`, donc requêtable via json_extract) sont sérialisées
/// dans `val`. Lignes sans clé exploitable -> ignorées. `val` est TOUJOURS du JSON valide par
/// construction (un `val` malformé ne peut donc pas naître de l'API ; le compilo garde de toute façon
/// `json_valid` en lecture).
pub(crate) fn build_lookup_kv(key_field: &str, rows: &[Value]) -> (Vec<(String, String)>, Vec<String>) {
    let mut out_cols: Vec<String> = Vec::new();
    let mut kv: Vec<(String, String)> = Vec::new();
    for row in rows {
        let Some(obj) = row.as_object() else { continue };
        let key = match obj.get(key_field).and_then(value_to_lookup_str) {
            Some(k) if !k.is_empty() => k,
            _ => continue,
        };
        let mut val = serde_json::Map::new();
        for (k, v) in obj {
            if k == key_field || !soql_ident_ok(k) {
                continue;
            }
            if !out_cols.iter().any(|c| c == k) {
                out_cols.push(k.clone());
            }
            val.insert(k.clone(), v.clone());
        }
        kv.push((key, Value::Object(val).to_string()));
    }
    (kv, out_cols)
}

/// GET /api/lookups -> liste des lookups déclarés (depuis lookup_meta) + nombre de lignes par lookup.
pub(crate) async fn lookups_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    crate::req_conn!(st, au, conn);
    // `P10.7-f` (rang 4, vague b) — L'INVENTAIRE DES LOOKUPS EST ENTIER OU AVOUÉ. Avant : DEUX `unwrap()`
    // (une table `lookup_meta` retirée PANIQUAIT — une panique n'est pas un aveu) puis
    // `rows.flatten().collect::<Vec<_>>()`, qui jetait la ligne dont le mappeur échoue (`name` corrompu,
    // colonne de migration que la connexion qui sert ne voit pas encore) et servait le reste comme une
    // liste complète. Un lookup absent d'ici se lit « ce lookup n'existe pas », et c'est la conclusion la
    // plus trompeuse du rang : la commande `lookup <nom> …` de GXQL CONTINUE de fonctionner sur lui (elle
    // lit `lookup_kv`, pas cette vue), donc un enrichissement qu'on croit absent est en réalité
    // INVISIBLE — on le recharge par un upload qui REMPLACE intégralement son contenu, et l'ancien est
    // perdu pour de bon. Même forme d'aveu que `users_list` dans ce fichier
    // (`liste_bornee::corps_de_liste_illisible` : `lookups` présente et VIDE, `error` nomme la cause).
    let lues: rusqlite::Result<Vec<Value>> = conn
        .prepare(
            "SELECT m.name, m.key_field, m.cols, m.updated, \
             (SELECT COUNT(*) FROM lookup_kv k WHERE k.name=m.name) \
             FROM lookup_meta m ORDER BY m.name",
        )
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok(json!({
                    "name": r.get::<_, String>(0)?,
                    "key_field": r.get::<_, Option<String>>(1)?,
                    "cols": r.get::<_, Option<String>>(2)?,
                    "updated": r.get::<_, Option<i64>>(3)?,
                    "rows": r.get::<_, i64>(4)?,
                    // D12 — origine du contenu (badge managed, cohérent avec rule/parser/playbook). Les lookups
                    // n'ont ni seed builtin ni overlay config.d : tout lookup est créé via l'UI/API => 2 (perso).
                    "managed": 2,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
    match lues {
        Ok(rows) => Json(json!({ "lookups": rows })),
        Err(_) => Json(crate::handlers::liste_bornee::corps_de_liste_illisible(json!({}), "lookups")),
    }
}

/// POST /api/lookups {name, key_field, rows:[{...}]} -> REMPLACE intégralement le contenu du lookup
/// `name` (UPSERT, val = JSON des colonnes hors `key_field`). Valide name/key_field via soql_ident_ok.
pub(crate) async fn lookup_upload(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    let name = b.trimmed("name");
    let key_field = b.trimmed("key_field");
    // #1c garde-fou #1 (lookup) : nom + champ-clé au format identifiant GXQL (soql_ident_ok), rows = tableau.
    if !soql_ident_ok(&name) {
        return bad_req("nom de lookup invalide (alphanumérique + _)");
    }
    if !soql_ident_ok(&key_field) {
        return bad_req("champ-clé invalide (alphanumérique + _)");
    }
    let Some(rows) = b.get("rows").and_then(|v| v.as_array()) else {
        return bad_req("champ 'rows' (tableau d'objets) requis");
    };
    let (kv, out_cols) = build_lookup_kv(&key_field, rows);
    crate::req_conn!(st, au, conn);
    // #1c garde-fou #6 : remplacement ATOMIQUE fail-closed + audit #1b (ledger + event plume-config). Si un
    // write ou l'audit échoue -> ROLLBACK (aucun remplacement partiel, aucune mutation sans trace).
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "lookup", "remplacement d'une table d'enrichissement", CAUSE_TABLE_D_ENRICHISSEMENT_INCHANGEE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<()> = (|| {
        conn.execute("DELETE FROM lookup_kv WHERE name=?1", params![name])?;
        {
            let mut ins = conn.prepare("INSERT OR REPLACE INTO lookup_kv(name,\"key\",val) VALUES(?1,?2,?3)")?;
            for (k, v) in &kv {
                ins.execute(params![name, k, v])?;
            }
        }
        conn.execute(
            "INSERT OR REPLACE INTO lookup_meta(name,key_field,cols,updated) VALUES(?1,?2,?3,?4)",
            params![name, key_field, out_cols.join(","), now()],
        )?;
        audit_config_change(
            &conn, "config.lookup.upload",
            &format!("lookup '{name}' ({} lignes) chargé par {}", kv.len(), au.name), 2,
            &format!("table d'enrichissement '{name}' remplacée ({} lignes) par {}", kv.len(), au.name),
            &json!({ "op": "upload", "kind": "lookup", "name": name, "rows": kv.len(), "actor": au.name }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        // `P10.24-x` — le remplacement n'est annoncé qu'une fois la transaction VALIDÉE.
        Ok(()) => match valider_la_transaction(&conn) {
            Ok(()) => Json(json!({ "name": name, "rows": kv.len(), "cols": out_cols })).into_response(),
            Err(e) => {
                eprintln!("[lookup] WARN remplacement de '{name}' NON validé : {e}");
                err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_TABLE_D_ENRICHISSEMENT_INCHANGEE)
            }
        },
        Err(e) => { let _ = conn.execute_batch("ROLLBACK"); servir_l_echec_de_la_transaction_d_audit("[lookup]", &format!("remplacement de '{name}'"), &e) }
    }
}

/// DELETE /api/lookups/{name} -> supprime le lookup (lignes kv + métadonnées). #1c : audit fail-closed.
pub(crate) async fn lookup_delete(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(name): Path<String>) -> Response {
    if !soql_ident_ok(&name) {
        return bad_req("nom de lookup invalide");
    }
    crate::req_conn!(st, au, conn);
    // existe ? (pour renvoyer 404 sans ouvrir de transaction inutile) `P10.20-l` — trois issues : lue, la suppression
    // suit ; absente, le 404 d'avant ; lecture ratée, 503 nommé, rien n'est supprimé.
    match conn.query_row("SELECT 1 FROM lookup_meta WHERE name=?1", params![name], |_| Ok(())).optional() {
        Ok(Some(())) => {}
        Ok(None) => return not_found("lookup introuvable"),
        Err(e) => {
            let (cid, refus) = err_json_et_identifiant(StatusCode::SERVICE_UNAVAILABLE, CAUSE_TABLE_D_ENRICHISSEMENT_NON_SUPPRIMEE_NON_LUE);
            eprintln!("[lookup] WARN table d'enrichissement à supprimer NON lue, rien n'est supprimé ({}) : {e}", cid.unwrap_or_default());
            return refus;
        }
    }
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "lookup", "suppression d'une table d'enrichissement", CAUSE_TABLE_D_ENRICHISSEMENT_INCHANGEE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<()> = (|| {
        conn.execute("DELETE FROM lookup_kv WHERE name=?1", params![name])?;
        conn.execute("DELETE FROM lookup_meta WHERE name=?1", params![name])?;
        audit_config_change(
            &conn, "config.lookup.delete",
            &format!("lookup '{name}' supprimé par {}", au.name), 3,
            &format!("table d'enrichissement '{name}' supprimée par {}", au.name),
            &json!({ "op": "delete", "kind": "lookup", "name": name, "actor": au.name }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        // `P10.24-x` — la suppression n'est annoncée qu'une fois la transaction VALIDÉE.
        Ok(()) => match valider_la_transaction(&conn) {
            Ok(()) => Json(json!({ "ok": true, "deleted": true })).into_response(),
            Err(e) => {
                eprintln!("[lookup] WARN suppression de '{name}' NON validée : {e}");
                err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_TABLE_D_ENRICHISSEMENT_INCHANGEE)
            }
        },
        Err(e) => { let _ = conn.execute_batch("ROLLBACK"); servir_l_echec_de_la_transaction_d_audit("[lookup]", &format!("suppression de '{name}'"), &e) }
    }
}
