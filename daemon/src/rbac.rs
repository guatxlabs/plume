//! Autorisation (default-deny) & gouvernance multi-tenant : ordre des rôles (`role_rank`/`role_satisfies`/
//! `MinRole`/`route_min_role`/`rbac_gate`), grants SSO/per-tenant (`sso_grants`/`grant_role_for`/
//! `default_grant`/`platform_user_is_superadmin`), résolution d'accès (`TenantAccess`/`resolve_tenant_access`),
//! marqueur opérateur cross-tenant (`OPERATOR_ACCESS_*`/`operator_access_should_emit`/`DecisionDeFenetre`/`emit_operator_access`/`TraceDAccesOperateur`/
//! `control_ledger_prev_hash`/`control_ledger_append`/`control_ledger_verify_conn`), garde de gestion tenant (`mgmt_*`/`tenant_mgmt_gate`/`can_manage_grants`/
//! `valid_grant_role`/`platform_user_name_ok`/`gen_control_id`/`ensure_platform_user`/`ensure_platform_user_conn`/
//! `le_geste_retirerait_le_dernier_administrateur` — `P10.21-r`, lue dans la transaction du geste ;
//! `poser_l_identite_scim_conn`/`rattachement_scim_conn`/`migrate_control_provenance_scim` — `P10.34-h`, provenance SCIM)
//! et l'audit (`audit_tenant_event`/`tenant_db_path`). Extrait de main.rs (refactor split #25 — byte-identique).
use crate::*;

/// #2b — ordre des rôles pour MAX(grants) : admin(3) > editor(2) > viewer(1) > inconnu(0).
pub(crate) fn role_rank(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "editor" => 2,
        "viewer" => 1,
        // #59 : un rôle COMPOSABLE défini rank comme sa BASE (jamais au-dessus) ; un nom inconnu -> 0
        // (DEFAULT-DENY). Les rôles de base ci-dessus court-circuitent -> mode 0 byte-identique.
        _ => match effective_base_role(role).as_str() {
            "admin" => 3,
            "editor" => 2,
            "viewer" => 1,
            _ => 0,
        },
    }
}

/// #2b (spec B.3) — parse les groupes Authentik -> (map tenant->rôle EFFECTIF, is_superadmin). Convention :
///  - `plume-superadmin` OU le groupe configuré `sso_group_superadmin` -> is_superadmin=true (anti-lockout,
///    cohérent avec sso_role du mode 0) ;
///  - `plume-<tenant>-<role>` (role ∈ admin|editor|viewer, enum FERMÉ ; slug via rsplit -> le dernier
///    segment est le rôle, le slug peut contenir des '-') -> grant (tenant, role) ;
///  - legacy mono-tenant `plume-admin|editor|viewer` (= sso_group_admin/editor, ou noms canoniques) ->
///    grant ("default", role) [rétro-compat] ;
///  - rôle EFFECTIF par tenant = MAX (un user dans plume-acme-viewer ET plume-acme-admin est admin sur acme).
/// N'est appelée QU'EN MODE 1 (auth_guard mode 0 reste sur sso_role -> INVARIANT strict).
pub(crate) fn sso_grants(st: &AppState, groups: &str) -> (HashMap<String, String>, bool) {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut superadmin = false;
    let mut grant = |t: &str, role: &str| {
        let e = map.entry(t.to_string()).or_insert_with(|| "viewer".to_string());
        if role_rank(role) > role_rank(e) {
            *e = role.to_string();
        }
    };
    for g in groups.split(|c| c == '|' || c == ',') {
        let g = g.trim();
        if g.is_empty() {
            continue;
        }
        if g == "plume-superadmin" || g == st.sso_group_superadmin.as_str() {
            superadmin = true;
            continue;
        }
        // legacy mono-tenant -> tenant `default` (rétro-compat ; noms configurés admin/editor inclus).
        if g == st.sso_group_admin.as_str() || g == "plume-admin" {
            grant("default", "admin");
            continue;
        }
        if g == st.sso_group_editor.as_str() || g == "plume-editor" {
            grant("default", "editor");
            continue;
        }
        if g == "plume-viewer" {
            grant("default", "viewer");
            continue;
        }
        // convention multi-tenant : plume-<tenant>-<role>.
        if let Some(rest) = g.strip_prefix("plume-") {
            if let Some((slug, role)) = rest.rsplit_once('-') {
                if matches!(role, "admin" | "editor" | "viewer") && tenant_slug_ok(slug) {
                    grant(slug, role);
                }
            }
        }
    }
    (map, superadmin)
}

/// #2b — un `platform_user` est-il super-admin plateforme ? Mode 0 (control=None) -> false.
pub(crate) fn platform_user_is_superadmin(st: &AppState, user: &str) -> bool {
    platform_user_superadmin_lu(st, user).unwrap_or(false)
}

/// `P10.31-i` — la même lecture, l'échec de lecture DISTINGUÉ de « pas super-administrateur » : compte absent ou mode 0
/// -> `Ok(false)` ; `platform_user` illisible -> `Err(constat)`, pour un appelant qui doit le nommer (503) au lieu de
/// servir un refus de droit dont la cause serait fausse.
pub(crate) fn platform_user_superadmin_lu(st: &AppState, user: &str) -> Result<bool, String> {
    let Some(cp) = st.tenants.control.as_ref() else {
        return Ok(false);
    };
    use rusqlite::OptionalExtension as _;
    let conn = cp.conn.lock();
    conn.query_row("SELECT is_superadmin FROM platform_user WHERE name=?1", params![user], |r| r.get::<_, i64>(0))
        .optional()
        .map(|v| v.is_some_and(|v| v != 0))
        .map_err(|e| e.to_string())
}

/// #2b — rôle de `user` POUR `tenant`. SSO : la map LIVE fait foi (révocation instantanée d'un groupe) ;
/// Basic/cookie : la table `grant` du control-plane (via resolve_user_tenant). `Ok(None)` = aucun grant sur ce
/// tenant ; `Err` = compte ou droits NON LUS (`P10.20-b`), jamais confondu avec l'absence de droit.
pub(crate) fn grant_role_for(st: &AppState, user: &str, tenant: &str, sso_map: Option<&HashMap<String, String>>) -> rusqlite::Result<Option<String>> {
    if let Some(map) = sso_map {
        return Ok(map.get(tenant).cloned());
    }
    Ok(resolve_user_tenant(st, user, Some(tenant))?.map(|(_, role)| role))
}

/// #2b — tenant par DÉFAUT (aucune sélection explicite header/param) : 1er grant en ordre STABLE. SSO : plus
/// petit slug ; Basic/cookie : 1er grant (resolve_user_tenant). `Ok(None)` = aucun grant ; `Err` = non lu.
pub(crate) fn default_grant(st: &AppState, user: &str, sso_map: Option<&HashMap<String, String>>) -> rusqlite::Result<Option<(String, String)>> {
    if let Some(map) = sso_map {
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        return Ok(keys.into_iter().next().map(|t| (t.clone(), map[t].clone())));
    }
    resolve_user_tenant(st, user, None)
}

/// `P10.20-b` — LES DROITS D'UN COMPTE N'ONT PAS ÉTÉ LUS : le plan de contrôle n'a rendu ni le compte de plateforme
/// ni ses droits. Ce n'est PAS « aucun droit » : servir le 403 d'avant affirmerait une absence que personne n'a lue.
pub(crate) const CAUSE_DROITS_DU_COMPTE_NON_LUS: &str = "DROITS DU COMPTE NON LUS : le plan de contrôle n'a pas pu \
     lire le compte de plateforme ou ses droits sur les tenants — ce n'est PAS « aucun droit » : l'accès n'est ni accordé \
     ni refusé sur cette lecture. Réessayez une fois le plan de contrôle de nouveau lisible.";

/// `P10.20-b` — LA LIGNE DU CATALOGUE DES TENANTS N'A PAS ÉTÉ LUE : ni « tenant disponible » ni « tenant inconnu ou
/// indisponible » n'est affirmé.
pub(crate) const CAUSE_CATALOGUE_DES_TENANTS_NON_LU: &str = "CATALOGUE DES TENANTS NON LU : le plan de contrôle n'a \
     pas pu lire la ligne du tenant demandé — ce n'est PAS « tenant inconnu ou indisponible » : son existence n'est ni \
     affirmée ni niée, et aucune base n'est servie. Réessayez une fois le plan de contrôle de nouveau lisible.";

/// `P10.20-b` — LE TENANT DEMANDÉ EST ACTIF, MAIS SA BASE N'A PAS PU ÊTRE OUVERTE : clé non résolue (coffre de secrets
/// injoignable) ou base non ouverte ou non préparée. Ce n'est ni « tenant inconnu ou indisponible » (403 d'une absence ou
/// d'une suspension établies) ni « catalogue non lu » : une panne du moment, et le demandeur est invité à réessayer.
/// Servie par la porte de l'accès inter-tenants, la porte d'entrée d'`auth_guard` (auth.rs) et les récepteurs poussés ;
/// la classe et le détail vont au journal du démon seul (`state::catalog_route` et `state::ready_lu`, une fois par
/// panne), jamais dans la réponse.
pub(crate) const CAUSE_BASE_DU_TENANT_NON_OUVERTE: &str = "BASE DU TENANT NON OUVERTE : le tenant demandé est actif, mais \
     sa base n'a pas pu être ouverte pour une cause du moment (clé non résolue ou base indisponible) — ce n'est PAS « tenant \
     inconnu ou indisponible » : rien n'est servi ni écrit, ni dans sa base ni dans une autre. Réessayez une fois sa base de \
     nouveau ouvrable.";

/// `P10.20-b` — le refus des portes d'entrée sur des droits non lus : 503, la phrase fixe, sans le texte du moteur ;
/// ce texte est dit au journal, jamais servi.
pub(crate) fn refus_des_droits_non_lus(cause_du_moteur: &rusqlite::Error) -> (StatusCode, String) {
    eprintln!("[rbac] WARN accès ni accordé ni refusé : compte de plateforme ou droits non lus : {cause_du_moteur}");
    (StatusCode::SERVICE_UNAVAILABLE, CAUSE_DROITS_DU_COMPTE_NON_LUS.to_string())
}

/// `P10.20-b` — le refus des portes d'entrée sur une ligne de catalogue non lue : 503, la phrase fixe, sans le texte
/// du moteur ; ce texte est dit au journal, jamais servi.
pub(crate) fn refus_du_catalogue_non_lu(cause_du_moteur: &rusqlite::Error) -> (StatusCode, String) {
    eprintln!("[rbac] WARN aucune base servie : ligne du catalogue des tenants non lue : {cause_du_moteur}");
    (StatusCode::SERVICE_UNAVAILABLE, CAUSE_CATALOGUE_DES_TENANTS_NON_LU.to_string())
}

/// #2b — accès RBAC per-tenant résolu par auth_guard (choke-point). `role` = rôle EFFECTIF pour `tenant`.
#[derive(Debug)]
pub(crate) struct TenantAccess {
    pub(crate) tenant: String,
    pub(crate) role: String,
    pub(crate) is_superadmin: bool,
    /// super-admin accédant à un tenant dont il n'est PAS membre normal -> déclenche le marqueur opérateur.
    pub(crate) cross_tenant: bool,
}

/// #2b (D3) — résout (tenant courant, rôle per-tenant, superadmin, cross-tenant) pour un USER réel (mode 1) :
///  - tenant courant = sélection explicite (header/param) sinon 1er grant ;
///  - MEMBRE (grant présent) -> son rôle per-tenant, cross_tenant=false ;
///  - PAS de grant + PAS superadmin -> 403 (aucun accès à ce tenant) ;
///  - PAS de grant + superadmin -> ACCÈS CROSS-TENANT : lecture = viewer (auditée), écriture = break-glass
///    (rôle admin BORNÉ, raison non vide) sinon 403. Le tenant doit exister/être résoluble (sinon 403).
/// Jamais d'écriture cross-tenant SILENCIEUSE : sans break-glass, une mutation d'un non-membre est refusée.
pub(crate) fn resolve_tenant_access(
    st: &AppState,
    user: &str,
    sso_map: Option<&HashMap<String, String>>,
    sso_superadmin: bool,
    requested: Option<&str>,
    mutating: bool,
    breakglass: Option<&str>,
) -> Result<TenantAccess, (StatusCode, String)> {
    let is_sa = if sso_map.is_some() { sso_superadmin } else { platform_user_is_superadmin(st, user) };
    let requested = requested.map(str::trim).filter(|s| !s.is_empty());
    // 1) Tenant courant.
    let tenant = match requested {
        Some(t) => t.to_string(),
        None => match default_grant(st, user, sso_map) {
            Ok(Some((t, _))) => t,
            Err(e) => return Err(refus_des_droits_non_lus(&e)),
            Ok(None) => {
                return if is_sa {
                    // super-admin sans tenant par défaut -> sélection explicite requise (jamais un tenant deviné).
                    Err((StatusCode::CONFLICT, "sélection de tenant requise (super-admin sans tenant par défaut)".into()))
                } else {
                    Err((StatusCode::FORBIDDEN, "aucun tenant accessible (grant requis)".into()))
                };
            }
        },
    };
    // 2) Membre normal du tenant -> son rôle per-tenant (admin chez A, viewer chez B).
    match grant_role_for(st, user, &tenant, sso_map) {
        Ok(Some(role)) => return Ok(TenantAccess { tenant, role, is_superadmin: is_sa, cross_tenant: false }),
        Ok(None) => {}
        Err(e) => return Err(refus_des_droits_non_lus(&e)),
    }
    // 3) Non-membre : seul un super-admin peut accéder (cross-tenant, audité) ; sinon 403.
    if !is_sa {
        return Err((StatusCode::FORBIDDEN, "aucun accès à ce tenant (grant requis)".into()));
    }
    // Le tenant doit exister ET être résoluble (fail-closed : jamais d'accès à un tenant fantôme/suspendu).
    // `P10.20-b` — QUATRE ISSUES : un tenant ACTIF dont la clé n'est pas résolue n'est plus « inconnu ou indisponible » :
    // 503 nommé, sans la cause (dite au journal par `state::catalog_route`, une fois par panne).
    match st.tenants.disponibilite_lu(&tenant) {
        Ok(OuvertureDuTenant::Servie(())) => {}
        Ok(OuvertureDuTenant::NonServable) => return Err((StatusCode::FORBIDDEN, "tenant inconnu ou indisponible".into())),
        Ok(OuvertureDuTenant::NonOuvert(_)) => {
            return Err((StatusCode::SERVICE_UNAVAILABLE, CAUSE_BASE_DU_TENANT_NON_OUVERTE.to_string()))
        }
        Err(e) => return Err(refus_du_catalogue_non_lu(&e)),
    }
    if mutating {
        // ÉCRITURE cross-tenant = break-glass EXPLICITE (raison non vide), sinon 403. Jamais silencieuse.
        match breakglass.map(str::trim).filter(|r| !r.is_empty()) {
            Some(_) => Ok(TenantAccess { tenant, role: "admin".into(), is_superadmin: true, cross_tenant: true }),
            None => Err((StatusCode::FORBIDDEN, "écriture cross-tenant interdite sans break-glass (en-tête X-Plume-Breakglass: <raison>)".into())),
        }
    } else {
        // LECTURE cross-tenant = viewer (read-only), auditée par le marqueur opérateur (émis par auth_guard).
        Ok(TenantAccess { tenant, role: "viewer".into(), is_superadmin: true, cross_tenant: true })
    }
}

/// Capability MINIMALE d'une route (modèle DEFAULT-DENY). Les rôles ne forment PAS un ordre total :
/// `agent` (ingest machine, token Bearer) est ORTHOGONAL à viewer/editor. D'où un enum + `role_satisfies`
/// plutôt qu'un simple `>=`. L'admin est traité EN AMONT (rbac_gate court-circuite -> Ok) : ici, rôles
/// NON-admin uniquement.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum MinRole {
    /// Lecture : viewer, editor (GET + POST de lecture query/search/cancel + assets statiques).
    Read,
    /// Écriture éditoriale : editor (CRUD détection/cases/dashboards/vues/panneaux/lookups/ack…).
    Write,
    /// Réservé administrateur (secrets/config sensibles, armement réponse, gestion users/tenants…).
    Admin,
    /// Ingest machine-to-machine : agent (Bearer) OU editor/admin (compte Basic collecteur) — JAMAIS viewer.
    Ingest,
    /// Endpoints responder agent (poll/résultat) : rôle `agent` (le handler ré-exige `agent`).
    Agent,
}

/// Un rôle NON-admin satisfait-il la capability minimale d'une route ? (l'admin est court-circuité en amont).
pub(crate) fn role_satisfies(role: &str, need: MinRole) -> bool {
    match need {
        // #39 — `client` (jeton read-scoped client-read API) satisfait UNIQUEMENT la lecture, JAMAIS write/
        //  admin/ingest/agent -> read-only strict. Orthogonal à viewer (masqué au rank 0, cf. role_rank).
        MinRole::Read => matches!(role, "viewer" | "editor" | "client"),
        MinRole::Write => role == "editor",
        MinRole::Admin => false,
        MinRole::Ingest => matches!(role, "editor" | "agent"),
        MinRole::Agent => role == "agent",
    }
}

/// #2b — TABLE DE CAPABILITIES par route (DEFAULT-DENY). Chaque route déclare sa
/// capability MINIMALE ; une route MUTANTE non déclarée retombe sur `Admin` (fail-closed) au lieu d'être
/// ouverte à l'editor (ancienne allowlist fail-open). `mutating` distingue GET (lecture) de POST/DELETE
/// pour les routes à double méthode (ex : /api/mode GET=lecture, POST=armement admin). Robuste et testable.
pub(crate) fn route_min_role(path: &str, mutating: bool) -> MinRole {
    // 0) #52 DATASOURCE — surfaces de LECTURE EXTERNE (Grafana pointe SUR plume) : GXQL-over-HTTP + Prometheus
    //    read + stub Loki. TOUJOURS Read (GET comme POST) : read-only, aucune mutation, aucun SQL brut exposé
    //    (le handler ne consomme QUE `soql`/un sélecteur de métrique). Le masque #45 + RBAC s'appliquent DANS
    //    le handler (effective_masks du rôle). Un rôle `agent` NE satisfait PAS Read -> un token agent
    //    (ingest-only) ne peut pas lire ici ; viewer/editor oui ; admin court-circuité.
    if matches!(
        path,
        "/api/ds/query" | "/api/v1/query" | "/api/v1/query_range" | "/api/v1/labels" | "/api/v1/series"
            | "/loki/api/v1/query_range"
    ) || path.starts_with("/api/v1/label/")
    {
        return MinRole::Read;
    }
    // 1) INGEST machine-to-machine (agent Bearer + compte editor/admin collecteur) — jamais viewer.
    if matches!(
        path,
        "/api/ingest" | "/api/ingest/minio" | "/api/ingest/journal" | "/api/metrics/prom" | "/api/metrics/write" | "/loki/api/v1/push"
        // HEC (#16) — bring-your-own-forwarder : collector d'events = INGEST (token HEC=agent, ou compte
        // editor/admin collecteur ; jamais viewer). /health public (jamais ici). Miroir des autres ingest.
        | "/services/collector" | "/services/collector/event"
        // OTLP (#41) — récepteur OpenTelemetry traces = INGEST (Bearer=agent host-bound ; jamais viewer).
        // Miroir des autres récepteurs d'ingest ; le handler est en plus gaté par PLUME_OTLP_TRACES.
        | "/v1/traces"
    ) {
        return MinRole::Ingest;
    }
    // 2) RESPONDER agent (réclame/rapporte les actions approuvées) — rôle `agent` (handler ré-exige agent).
    //    v75 : /api/engagements/active = SEAM PULL enforcer (mêmes garanties agent host-bound) -> AVANT le bloc
    //    admin-only /api/engagements* de la section 3 (match exact prioritaire).
    if matches!(path, "/api/actions/pending" | "/api/actions/result" | "/api/engagements/active") {
        return MinRole::Agent;
    }
    // 2bis) MFA self-service (#44) : enrôlement/vérif/désactivation de SA PROPRE MFA -> tout compte
    //    authentifié (viewer+ ; l'admin est court-circuité). Le handler opère UNIQUEMENT sur `au.name` (self)
    //    -> pas d'accès aux données d'autrui. `Read` suffit (le CSRF cookie s'applique quand même aux POST).
    if path.starts_with("/api/mfa/") {
        return MinRole::Read;
    }
    // 2ter) #62 PRÉFÉRENCES UTILISATEUR self-service : lecture/écriture de SES PROPRES préférences d'UI ->
    //    tout compte authentifié (viewer+ ; admin court-circuité). Le handler opère UNIQUEMENT sur `au.name`
    //    (self) -> aucun accès aux données d'autrui. `Read` suffit MÊME pour le PUT (mutating) : ce n'est PAS
    //    une surface admin (préférences UI, jamais de secret ni d'autz) ; le CSRF cookie s'applique au PUT.
    //    Miroir EXACT du MFA self-service (2bis).
    if path.starts_with("/api/prefs") {
        return MinRole::Read;
    }
    // 2ter-bis) `P10.24-b` — CHANGER SON PROPRE MOT DE PASSE (`POST /api/password`) : tout compte authentifié (viewer+ ;
    //    admin court-circuité). Le handler opère UNIQUEMENT sur `au.name` et exige le mot de passe ACTUEL de ce compte,
    //    au verrou (compte, adresse) de `/api/login` — une route publique qui essaie déjà ce mot de passe : l'ouvrir au
    //    lecteur ne donne aucun essai de plus. La route était ADMIN parce qu'elle changeait le mot de passe de
    //    L'ADMINISTRATEUR (celui de l'assistant, à défaut celui de la configuration), quel que soit l'appelant ;
    //    MESURÉ le 2026-09-25 (témoins `mpra_`), un lecteur ou un éditeur n'avait AUCUN moyen de changer le sien. Les
    //    identifiants d'engagement restent refusés (toute mutation, `engagement_cred_write_gate`), le rôle `client`
    //    reste confiné à ses deux routes. Miroir du self-service MFA (2bis) et des préférences (2ter).
    if path == "/api/password" {
        return MinRole::Read;
    }
    // 2quater) SAVED QUERIES self-service : liste/crée/édite/supprime SES PROPRES requêtes GXQL nommées ->
    //    tout compte authentifié (viewer+ ; admin court-circuité). Le handler pose TOUJOURS `owner = au.name`
    //    (list `WHERE owner=?`, mutation `WHERE id=? AND owner=?`) -> aucun accès aux requêtes d'autrui (IDOR
    //    bloqué). Ce n'est PAS une surface admin (outillage analyste personnel, aucun secret ni autz) : `Read`
    //    suffit MÊME pour POST/PUT/DELETE (le CSRF cookie s'applique au mutant). Miroir du self-service #62/MFA.
    if path.starts_with("/api/saved-queries") {
        return MinRole::Read;
    }
    // 2quinquies) #16 IA CONSEIL (feature `ai` OFF par défaut -> bloc EXCLU à la compilation ; dans le build
    //    DÉFAUT aucune route /api/ai n'existe, route_min_role n'en voit jamais). L'ANALYSTE (viewer+) peut
    //    demander une traduction NL→GXQL et lire le statut. NL→GXQL est un POST mais READ-ONLY (l'IA PROPOSE,
    //    le compilo FERMÉ dispose ; ZÉRO exécution, aucune mutation, aucun SQL brut : le handler ne renvoie que
    //    du GXQL+SQL validés à réviser). `Read` suffit ; le CSRF cookie s'applique quand même au POST. Le CRUD
    //    providers (colonne `secret`=clé API/SecretRef) + presets + politique de redaction reste ADMIN : catch
    //    fail-closed `/api/ai` -> Admin, PLACÉ APRÈS les deux routes analyste (sinon elles tomberaient admin-only).
    #[cfg(feature = "ai")]
    {
        if path == "/api/ai/nl2soql" || path == "/api/ai/status" {
            return MinRole::Read;
        }
        if path.starts_with("/api/ai") {
            return MinRole::Admin;
        }
    }
    // 3) ADMIN-ONLY toutes méthodes (GET compris car secrets/config) :
    //    - users / connectors / retention / ledger : historique admin-only ;
    //    - notifiers : GET expose la colonne `config` (token ntfy / user:pass SMTP) -> ADMIN (fix MEDIUM) ;
    //    - actions (list/create/approve/cancel — pending|result déjà traités en 2) : moteur de réponse ;
    //    - password : reset du mdp admin (fix CRITICAL) ; setup : bootstrap (token-gated).
    if path.starts_with("/api/users")
        || path.starts_with("/api/tokens") // provisioning jetons agent/HEC (secrets) : GET compris -> ADMIN
        || path.starts_with("/api/idp") // #44 CRUD des providers IdP (client_secret / bind pw) : GET compris -> ADMIN

        || path.starts_with("/api/connectors")
        || path.starts_with("/api/destinations") // #50 outputs/destinations : SORTIE de données SOC hors du périmètre (data-exfil surface) + `config` porte le secret d'auth du sink -> ADMIN (GET compris)
        || path.starts_with("/api/processors") // #40 processeur d'ingest (filtre/masque/route) : config d'ingestion sensible -> ADMIN (GET compris)
        || path.starts_with("/api/index-policies") // #49 indexes logiques nommés : PILOTENT une purge destructive -> ADMIN (GET compris)
        || path.starts_with("/api/field-filters") // #45 field filters (masquage par champ) : config PII qui CONTRAINT viewer/editor -> ADMIN (GET compris)
        || path.starts_with("/api/notifiers")
        || path.starts_with("/api/retention")
        || path.starts_with("/api/ledger") // #38 ledger view + #59 /api/ledger/export (chaîne préservée) : GET compris -> ADMIN
        || path.starts_with("/api/ledger-sinks") // #59 sinks d'export streaming (secret_ref) : GET compris -> ADMIN
        || path.starts_with("/api/control-ledger") // `P10.7-r` export du journal de CONTRÔLE (accès superadmin, gestes d'admin) : ADMIN
        || path.starts_with("/api/legal-holds") // #59 legal-hold / rétention-lock (gouvernance destructive) : GET compris -> ADMIN
        // PURGE EXPLICITE D'ÉVÉNEMENTS : la seule surface qui DÉTRUIT des preuves à la demande. ADMIN-only,
        // GET compris (aucun GET n'existe aujourd'hui — le préfixe ferme d'avance toute lecture future de
        // périmètre/jeton). La route reste en plus fermée tant que `PLUME_PURGE_API` n'est pas armé.
        || path.starts_with("/api/purge")
        || path.starts_with("/api/roles") // #59 catalogue de rôles composables : GET compris -> ADMIN (super-admin en mode 1, re-check handler)
        || path.starts_with("/api/suppressions") // chantier whitelists→webui : GET (config sensible) + PUT (display-only) admin-only
        || path.starts_with("/api/actions")
        // BAN NATIF PLUME (chantier ② Phase 1) : `/api/netban` (list/add/remove) = contrôle d'enforcement réseau
        // (blocage HTTP d'une IP) -> ADMIN-only, GET compris (la liste des bans est une surface sensible). C'est
        // le canal qu'admin-console (plan de contrôle) appelle. Miroir de /api/actions (moteur de réponse).
        || path.starts_with("/api/netban")
        // #3 Phase 2 — AUTHORING de runbooks (bring-your-own) : CRUD + clone + enable/disable = surface admin
        // (contenu ADMIN-AUTHORED : gabarits GXQL de step 'search' + réf d'action de step 'response'). GET compris
        // (la vue d'authoring liste key/steps/match). NB : /api/cases/{id}/runbook(s) (picker/attach du wizard)
        // NE commence PAS par /api/runbooks -> reste editor+/viewer+ (section 6/7), inchangé.
        || path.starts_with("/api/runbooks")
        || path.starts_with("/api/engagements") // v75 : create/end/list/get = admin-only (break-glass) ; /active déjà capté en 2
        || path == "/api/setup"
        // #51 DAY-2 OPS — bundle de diagnostic (support hand-off) : GET admin-only (résumé de config +
        // échantillon d'events opérationnels). Allowlist non-secret dans le handler + re-check require_admin.
        || path == "/api/system/diag"
        || (path.starts_with("/api/dashboard/") && path.ends_with("/owner")) // `P11.25-f` réécrire le propriétaire d'un tableau : ADMIN (re-check `require_admin` dans le handler)
    {
        return MinRole::Admin;
    }
    // 4) /api/mode : lecture = viewer+ (l'UI affiche le mode) ; ARMEMENT (POST active) = ADMIN (fix HIGH).
    if path == "/api/mode" {
        return if mutating { MinRole::Admin } else { MinRole::Read };
    }
    // 5) #4a-bis — ARCHIVE / DÉSARCHIVE de case = action DELETE-LIKE (masque un case) => ADMIN (les autres
    //    routes /api/cases/* restent editor+). Miroir du re-check `au.role=="admin"` dans les handlers.
    if path.starts_with("/api/cases/") && (path.ends_with("/archive") || path.ends_with("/unarchive")) {
        return MinRole::Admin;
    }
    // 5bis) #39 — SUPPRESSION d'une politique SLA (config gouvernante multi-niveau) = DELETE-LIKE => ADMIN
    //   (re-check `au.is_admin()` dans le handler). L'UPSERT (POST /api/sla-policies) reste editor+ (section 7).
    //   Match par présence d'un id (path plus long) + mutation -> DELETE /api/sla-policies/{id}.
    if path.starts_with("/api/sla-policies/") && mutating {
        return MinRole::Admin;
    }
    // 5ter) #1c-toggle — (DÉS)ACTIVATION d'un contenu de détection (règle/parseur/playbook) via le suffixe
    //   `/enabled` (POST) = CHANGEMENT DE CONFIG SÉCU (activer/désactiver une détection modifie la posture) =>
    //   ADMIN (re-check `require_admin` dans le handler + audit non-purgeable). DOIT précéder la section 7 qui
    //   classe tout `/api/rules|/api/parsers|/api/playbooks` en editor+ (CRUD éditorial) : sans cette règle, un
    //   editor basculerait l'activation d'une règle. Fonctionne pour les overlays config.d (managed=1) via un
    //   override persistant. GET n'existe pas sur `/enabled` (capté en 6 -> viewer+, mais aucun handler GET).
    if mutating
        && path.ends_with("/enabled")
        && (path.starts_with("/api/rules/") || path.starts_with("/api/parsers/") || path.starts_with("/api/playbooks/"))
    {
        return MinRole::Admin;
    }
    // 6) LECTURE : GET/HEAD + POST de lecture (query/search/cancel, `mutating=false`) + assets statiques
    //    (fallback ServeDir) + inventaires (/api/sources, /api/me, /api/my-tenants, /api/overview…). viewer+.
    //    NB : les GET admin-only (users/notifiers/…) sont déjà captés en 3 -> jamais ici.
    if !mutating {
        return MinRole::Read;
    }
    // 7) MUTATIONS ÉDITORIALES LÉGITIMES (INVARIANT : l'editor garde ce CRUD) -> editor+.
    //    détection (rules/parsers/tests/reparse) + lookups + dashboards/vues/panneaux + playbooks (l'armement
    //    d'une action destructive est refusé PLUS LOIN, dans validate_detection_content) + cases (notes/liens/
    //    statut, hors archive) + ack d'alertes + mail/body.
    if path.starts_with("/api/rules")
        || path.starts_with("/api/parsers")
        || path == "/api/parser-test"
        || path == "/api/rule-test"
        // #37 détection avancée : corrélations + baselines = CRUD éditorial (GXQL borné, pas de SQL brut ni
        // d'action destructive) -> editor+, comme les règles. GET reste viewer+ (capté en section 6).
        || path.starts_with("/api/correlations")
        || path.starts_with("/api/baselines")
        || path.starts_with("/api/lookups")
        || path.starts_with("/api/views")
        || path.starts_with("/api/dashboards")
        || path.starts_with("/api/dashboard/")
        || path.starts_with("/api/panels")
        // #54 ergonomie dashboards : library panels / playlists / snapshots = CRUD éditorial (editor+).
        // GET (liste + snapshot par token = lecture seule) reste viewer+ (capté en section 6). Le snapshot
        // par token est read-only ; ses données sont DÉJÀ masquées à la capture (rôle du créateur).
        || path.starts_with("/api/library-panels")
        || path.starts_with("/api/playlists")
        || path.starts_with("/api/dashboard-snapshots")
        || path.starts_with("/api/playbooks")
        || path.starts_with("/api/cases")
        // #39 — UPSERT de politique SLA multi-niveau (POST /api/sla-policies) = CRUD éditorial (editor+) ; GET
        //  reste viewer+ (section 6) ; DELETE /api/sla-policies/{id} = admin (section 5bis, capté avant).
        || path == "/api/sla-policies"
        || path.starts_with("/api/alerts/") // ack-all + :id/ack (la LISTE /api/alerts est GET -> lecture en 6)
        || path == "/api/mail/body"
        // #53 : politiques de notification + silences = editor+ (GET viewer+ capté en 6). NB : la CONFIG des
        // canaux (/api/notifiers, secrets) reste ADMIN (section 3) ; ici on ne fait que ROUTER/MUTER — les
        // policies référencent des canaux par id sans lire leur secret. Create/delete ledgerisés (gouvernance).
        || path.starts_with("/api/notification-policies")
        || path.starts_with("/api/silences")
        // KNOWLEDGE OBJECTS (#46) : CRUD alias/calc/eventtype/tag = editor+ (ils façonnent la recherche de
        // tout le monde, comme les règles ; GET reste viewer+ capté en 6). Pas de SQL brut (expr calc via
        // `eval`, filtre eventtype via GXQL), pas d'action destructive -> editor légitime.
        || path.starts_with("/api/knowledge")
        // DATA MODELS + DATASETS (#47) : CRUD des modèles/objets/champs/datasets = editor+ (couche sémantique
        // PARTAGÉE, comme les knowledge objects ; GET reste viewer+ capté en 6). L'EXÉCUTION de Pivot/dataset
        // (/api/pivot/*, /api/datasets/{id}/run) est un POST de LECTURE (readonly_post -> mutating=false) -> capté
        // en 6 (Read) AVANT d'arriver ici. Pas de SQL brut (le Pivot génère du GXQL) -> editor légitime.
        || path.starts_with("/api/datamodels")
        || path.starts_with("/api/datasets")
        // #60 — SCHEDULED REPORTS : CRUD + run-now = editor+ (route l'exécution d'un dataset vers un notifier
        // admin-configuré, comme les notification-policies #53 ; run_as PLAFONNÉ au rôle du créateur -> pas
        // d'escalade). GET reste viewer+ (capté en 6). Le résultat est masqué #45 par le run_as, pas de SQL brut.
        || path.starts_with("/api/scheduled-reports")
        // #60 — WORKFLOW ACTIONS : CRUD = editor+ (métadonnées de menu ; kind='response' re-exige admin dans le
        // handler). GET (liste) + /resolve (readonly_post) = viewer+ (section 6). La réponse s'exécute via
        // /api/actions (admin + approbation + ledger) — jamais ici.
        || path.starts_with("/api/workflow-actions")
        // P11.3-a — MÉTADONNÉES D'AFFICHAGE DES SOURCES (libellé, catégorie, note, marquage « attendue ») :
        // un acquittement d'inventaire est un geste ÉDITORIAL, réversible et audité (sévérité 3 quand il
        // étouffe un signal) ; il ne touche ni la collecte, ni les règles, ni aucun secret -> editor+.
        // GET (liste brute) = lecture viewer+ (section 6) : l'inventaire rend déjà ces colonnes à tout rôle.
        || path.starts_with("/api/sources/settings")
        // P11.10-a — CE QU'ON ATTEND D'UN HÔTE (signal attendu / silence attendu / retiré) : déclarer une
        // machine de son propre parc est un geste ÉDITORIAL, réversible et audité — à la sévérité 3 quand
        // il éteint le dead-man's-switch de parc sur cette machine. Il ne touche ni la collecte, ni les
        // règles, ni la rétention, ni aucun secret -> editor+. GET (liste brute) = viewer+ (section 6) :
        // l'inventaire de flotte rend déjà ces colonnes à tout rôle.
        || path.starts_with("/api/hosts/settings")
    {
        return MinRole::Write;
    }
    // 8) DEFAULT-DENY : toute MUTATION non déclarée (route oubliée / future) -> ADMIN (fail-closed).
    //    Les routes de GESTION DES TENANTS (/api/tenants*) tombent ICI : admin passe (court-circuit) puis
    //    `tenant_mgmt_gate` (mode 1) applique le fin superadmin/tenant-admin ; mode 0 : handlers inertes.
    MinRole::Admin
}

/// #2b — GATE RBAC per-rôle, EXTRAIT du choke-point pour testabilité (rôle = le rôle PER-TENANT résolu).
/// Modèle DEFAULT-DENY : admin=total (superuser, identique à l'historique où il passait tous les gardes) ;
/// sinon la route déclare sa capability minimale (route_min_role) et le rôle doit la satisfaire, faute de
/// quoi 403. Une mutation OUBLIÉE de la table est fermée à l'admin (jamais ouverte à l'editor).
/// #59 — mappe une route SENSIBLE vers la permission SOUSTRACTIBLE qui la garde (pour les rôles composables
/// basés-admin : un `deny` retire l'accès MÊME à un base=admin). None -> aucune perm dédiée (la capacité de
/// route de base suffit). Enum FERMÉ (KNOWN_DENY_PERMS). raw_sql est géré à part (raw_sql_allowed).
pub(crate) fn route_denied_perm(path: &str) -> Option<&'static str> {
    if path.starts_with("/api/users") || path.starts_with("/api/tokens") {
        return Some("manage_users");
    }
    if path.starts_with("/api/actions") || path.starts_with("/api/engagements") {
        return Some("arm_response");
    }
    if path.starts_with("/api/ledger") {
        return Some("ledger_export");
    }
    // Un rôle composable base=admin peut se voir RETIRER la purge sans perdre le reste de l'autorité admin :
    // « admin » n'est pas forcément le bon quantum d'autorité pour détruire des preuves. Soustractif comme
    // les autres (jamais additif), et enfermé dans l'enum `KNOWN_DENY_PERMS`.
    if path.starts_with("/api/purge") {
        return Some("purge_events");
    }
    None
}

pub(crate) fn rbac_gate(role: &str, path: &str, mutating: bool) -> Result<(), (StatusCode, &'static str)> {
    if role == "admin" {
        return Ok(());
    }
    // #39 CORRECTIVE (couche b/2) — INVARIANT d'autorisation AUTH-INDÉPENDANT : le rôle `client` (client-read
    // API) est CONFINÉ aux routes client-read PEU IMPORTE l'origine de l'identité (jeton kind='client', grant,
    // SSO, SCIM, futur). Sans ça, un `client` sur une LECTURE (/api/query,/api/cases,/api/alerts…) recevait des
    // données tenant (route Read + masquage OPT-IN -> masque vide sans field-filter). client_bearer_path est
    // l'allowlist CANONIQUE des 2 routes client-read (réutilisée ici). Hors de cette allowlist -> 403 (jamais un
    // 200 masqué-vide). SUR l'allowlist -> on RETOMBE sur la logique normale (role_satisfies) : /api/client/cases
    // en GET = Read -> Ok ; une éventuelle mutation retombe en DEFAULT-DENY=Admin -> 403 (read-only strict gardé).
    if role == "client" && !client_bearer_path(path) {
        return Err((StatusCode::FORBIDDEN, "rôle client confiné aux routes client-read"));
    }
    // #59 RÔLE COMPOSABLE : un nom NON-intégré résout vers son PLAFOND (base_role) — jamais au-dessus. Un
    // rôle de base (viewer/editor/agent) OU un catalogue VIDE (mode 0) -> custom_role_lookup=None -> le
    // chemin historique ci-dessous reste BYTE-IDENTIQUE. DEFAULT-DENY : un nom inconnu n'est pas un custom
    // défini -> il n'est pas non plus un base -> role_satisfies(inconnu, _) = false -> 403.
    if let Some(rd) = custom_role_lookup(role) {
        if rd.base == "admin" {
            // Base=admin : autorité admin MOINS les perms explicitement RETIRÉES (soustractif, jamais additif).
            if let Some(perm) = route_denied_perm(path) {
                if role_perm_denied(role, perm) {
                    return Err((StatusCode::FORBIDDEN, "capacité retirée à ce rôle (permission refusée)"));
                }
            }
            return Ok(());
        }
        // Base=viewer|editor : gate sur la capacité de route de la BASE (jamais plus haut).
        let need = route_min_role(path, mutating);
        if role_satisfies(&rd.base, need) {
            return Ok(());
        }
        return Err((StatusCode::FORBIDDEN, "réservé à l'administrateur"));
    }
    let need = route_min_role(path, mutating);
    if role_satisfies(role, need) {
        return Ok(());
    }
    // Message aligné sur l'historique : viewer en écriture = "lecture seule" ; sinon "réservé à l'admin".
    let msg = if role == "viewer" && mutating {
        "lecture seule (rôle viewer)"
    } else {
        "réservé à l'administrateur"
    };
    Err((StatusCode::FORBIDDEN, msg))
}

// #2b/D3/R9 — MARQUEUR OPÉRATEUR cross-tenant : debounce du 2e ledger (event tenant-visible) + control_ledger.
pub(crate) const OPERATOR_ACCESS_DEBOUNCE_S: i64 = 600; // 1 event tenant-visible / 10 min / (superadmin,tenant)

/// `P10.21-q` — LA FENÊTRE DE DEBOUNCE d'un couple (opérateur, tenant), EN DEUX TEMPS : RÉSERVÉE par
/// l'accès qui va écrire l'événement, CONFIRMÉE seulement une fois l'INSERT réussi. Seule une fenêtre
/// confirmée couvre une lecture débouncée : avant, la fenêtre était armée AVANT l'écriture, et une lecture
/// concurrente s'appuyait sur une trace qui pouvait ne jamais exister. `jeton` désigne la réservation, pour
/// que l'échec d'un accès n'efface ni la réservation d'un autre ni une fenêtre déjà confirmée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FenetreDAccesOperateur {
    pub(crate) depuis: i64,
    pub(crate) jeton: u64,
    pub(crate) confirmee: bool,
}

pub(crate) static OPERATOR_ACCESS_LAST: std::sync::OnceLock<Mutex<HashMap<(String, String), FenetreDAccesOperateur>>> =
    std::sync::OnceLock::new();

/// Jetons de réservation : uniques au processus, jamais réutilisés.
static OPERATOR_ACCESS_JETON: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `P10.21-q` — CE QUE LA FENÊTRE DIT À UN ACCÈS : couvert par un événement DÉJÀ ÉCRIT, ou à lui d'écrire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecisionDeFenetre {
    /// Un événement de ce couple est écrit et confirmé dans la fenêtre : la lecture s'appuie sur lui.
    Couverte,
    /// L'accès doit écrire l'événement ; il confirme (`confirmer_la_fenetre`) après un INSERT réussi, ou
    /// oublie (`oublier_la_reservation`) sur un échec.
    Reservee(u64),
}

/// `Couverte` si une fenêtre CONFIRMÉE de ce (superadmin, tenant) court encore et que l'accès n'est pas
/// forcé (break-glass) ; sinon RÉSERVE la fenêtre et rend son jeton. Une réservation non confirmée (une
/// écriture en cours ailleurs) ne couvre RIEN : l'accès qui la voit écrit lui-même sa trace (décision par
/// défaut `P10.21-q` : quelques événements en double pendant un INSERT en cours plutôt qu'un accès sans
/// trace). Un accès FORCÉ écrit toujours son événement, mais ne pose pas sa réservation PAR-DESSUS une
/// fenêtre confirmée qui court : elle reste en place (son événement est écrit), et l'échec du forcé
/// n'oublie que son propre jeton, absent de la table. Aucun verrou n'est tenu pendant l'écriture. Borné
/// anti-OOM (4096).
pub(crate) fn operator_access_should_emit(superadmin: &str, tenant: &str, now_i: i64, force: bool) -> DecisionDeFenetre {
    let cell = OPERATOR_ACCESS_LAST.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = cell.lock();
    if g.len() > 4096 {
        g.retain(|_, f| now_i - f.depuis < OPERATOR_ACCESS_DEBOUNCE_S);
    }
    let key = (superadmin.to_string(), tenant.to_string());
    let confirmee_qui_court = g.get(&key).is_some_and(|f| f.confirmee && now_i - f.depuis < OPERATOR_ACCESS_DEBOUNCE_S);
    if confirmee_qui_court && !force {
        return DecisionDeFenetre::Couverte;
    }
    let jeton = OPERATOR_ACCESS_JETON.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if !confirmee_qui_court {
        g.insert(key, FenetreDAccesOperateur { depuis: now_i, jeton, confirmee: false });
    }
    DecisionDeFenetre::Reservee(jeton)
}

/// `P10.21-q` — L'ÉVÉNEMENT DE CETTE RÉSERVATION EST ÉCRIT (horodaté `depuis`) : la fenêtre est confirmée
/// et couvre désormais les lectures. Une fenêtre déjà confirmée par un événement plus récent est gardée.
/// LIMITE : cette garde n'a pas de témoin. `now()` est en secondes ; deux confirmations de la même seconde
/// sont équivalentes, et une confirmation plus ANCIENNE qu'une fenêtre déjà confirmée suppose un INSERT
/// horodaté avant un autre mais terminé après lui, à la seconde près — une course que seule une attente
/// chronométrée produirait.
fn confirmer_la_fenetre(superadmin: &str, tenant: &str, jeton: u64, depuis: i64) {
    let cell = OPERATOR_ACCESS_LAST.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = cell.lock();
    let key = (superadmin.to_string(), tenant.to_string());
    if g.get(&key).is_some_and(|f| f.confirmee && f.depuis >= depuis) {
        return;
    }
    g.insert(key, FenetreDAccesOperateur { depuis, jeton, confirmee: true });
}

/// `P10.21-q` — L'ÉVÉNEMENT DE CETTE RÉSERVATION N'EST PAS ENTRÉ : la réservation est oubliée si elle est
/// encore la sienne. Celle d'un accès concurrent, ou une fenêtre confirmée par lui, restent en place.
fn oublier_la_reservation(superadmin: &str, tenant: &str, jeton: u64) {
    if let Some(cell) = OPERATOR_ACCESS_LAST.get() {
        let mut g = cell.lock();
        let key = (superadmin.to_string(), tenant.to_string());
        if g.get(&key).is_some_and(|f| f.jeton == jeton) {
            g.remove(&key);
        }
    }
}

/// `P10.7-o` — LE HACHAGE DU DERNIER MAILLON DU CONTROL-PLANE, celui auquel la prochaine entrée doit
/// s'accrocher. Jumelle EXACTE de `ledger_prev_hash` (cf. `ledger.rs`), sur l'AUTRE base : elle n'existe
/// que pour DISCRIMINER SUR L'ERREUR.
///  - `QueryReturnedNoRows` = journal VIERGE = l'ORIGINE LÉGITIME. La toute première écriture s'accroche
///    à la chaîne VIDE : chemin nominal, il réussit et reste MUET ;
///  - TOUT autre échec (base illisible, clé `PLUME_CONTROL_KEY` absente, verrou, table absente, colonne
///    d'un type inattendu) = on ne SAIT PAS à quoi s'accrocher -> `Err`, et l'appelant REFUSE d'écrire.
pub(crate) fn control_ledger_prev_hash(conn: &Connection) -> rusqlite::Result<String> {
    match conn.query_row("SELECT hash FROM control_ledger ORDER BY id DESC LIMIT 1", [], |r| r.get::<_, String>(0)) {
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(String::new()), // journal vierge : origine légitime
        autre => autre,                                                 // lu, ou illisible — jamais confondus
    }
}

/// #2b (D3) — journal d'audit hash-chaîné du CONTROL-PLANE (append-only, tamper-evident). Mode 0
/// (control=None) -> no-op. Sert superadmin.read/superadmin.write (accès cross-tenant) + futures mutations
/// catalogue. `detail` peut porter la raison du break-glass. Best-effort (n'interrompt pas la requête).
///
/// `P10.7-o` — CE QU'IL FAISAIT AVANT LE 2026-08-31 : un `unwrap_or_default()` confondait « journal
/// vierge » et « lecture impossible ». Une lecture ratée en MILIEU de chaîne écrivait donc un maillon de
/// `prev_hash` VIDE — un ORPHELIN cohérent avec lui-même, en tête d'une chaîne neuve que personne n'a
/// déclarée. C'est LE journal des accès superadmin cross-tenant et des ouvertures d'urgence.
///
/// POURQUOI LE MÊME GESTE QUE `ledger_append` — et la raison a CHANGÉ le 2026-08-31, dans la journée.
/// Au moment où cette clé a été posée (`P10.7-o`), la table de ce journal n'avait aucun code de
/// production qui recalculât sa chaîne : le raisonnement du journal voisin (« refuser, parce que marquer
/// la rupture exigerait d'apprendre DEUX tolérances aux DEUX ancrages du vérificateur ») ne s'appuyait
/// donc sur rien ici, et sa CONCLUSION tenait a fortiori — un orphelin posé sur cette table n'était
/// accusé par personne. `P10.7-p` a comblé ce manque : `control_ledger_verify_conn` (juste en dessous)
/// applique désormais les DEUX MÊMES ancrages à cette table, et le raisonnement du voisin vaut
/// maintenant ici À LA LETTRE.
///
/// CE QUE L'ARRIVÉE DU VÉRIFICATEUR NE CHANGE PAS — le refus reste le bon geste, pour trois raisons
/// dont deux étaient déjà écrites :
///  - « marquer la rupture » coûterait une colonne, donc une MIGRATION du control-plane, et « déclarer
///    une chaîne neuve » demanderait aux deux ancrages d'apprendre à laisser passer un chaînon vide —
///    c'est-à-dire de créer le chemin par lequel une chaîne rompue devient verte ;
///  - le coût du refus est celui qu'on payait déjà : dans presque tous les modes d'échec de la lecture,
///    l'`INSERT` échouerait lui aussi — l'entrée était DÉJÀ perdue. Refuser perd la même entrée et le DIT ;
///  - et pour les `kind` les plus sensibles (`superadmin.read`/`superadmin.write`), `emit_operator_access`
///    tient un SECOND journal DANS la base du tenant visité. Ce second journal ne remplace pas le premier :
///    il est DÉBOUNCÉ en lecture. Depuis `P10.21-g` son `INSERT` est compté, et la perte de l'un ou
///    l'autre journal monte `acces_operateur_non_traces` (`metrics.rs`) ; depuis `P10.21-p`, un accès
///    dont AUCUN des deux journaux n'a pris la trace est refusé avant d'être servi.
///
/// `P10.20-z` — L'`INSERT` N'EST PLUS AVALÉ, ET L'ISSUE EST RENDUE. Jusque-là il s'écrivait sous
/// `let _ =`, la forme SANS branche d'échec : un changement de rôle, de grant ou de tenant était confirmé
/// à l'exploitant pendant que sa ligne manquait au journal, et rien ne le disait. L'issue est
/// `MaillonDeRegistre` — le type du journal voisin, et c'est le MÊME sens : un maillon d'une chaîne de
/// hachage tamper-evident est inscrit, ou il ne l'est pas et la cause est portée. Un type propre ne
/// distinguerait rien de plus : l'absence de plan de contrôle (mode 0) est elle aussi « aucun maillon
/// inscrit », avec sa cause nommée, et aucun appelant de production ne l'atteint (chacun a déjà exigé le
/// plan de contrôle pour faire son geste).
///
/// CE QUE LE VÉRIFICATEUR NE RATTRAPERA PAS — mesuré par témoin (`jae_`) : quatre appels, trois lignes,
/// `control_ledger_verify_conn` rend « trois maillons intègres, aucune rupture », le verdict d'un journal
/// complet. Le maillon suivant s'accroche au dernier PRÉSENT, et l'identifiant ne saute pas (clé primaire
/// sans `AUTOINCREMENT`). L'aveu À L'ÉCRITURE est donc le seul endroit où la perte se voit.
///
/// L'AVEU NE PORTE QUE LE `kind` — vocabulaire fermé (`superadmin.*`, `tenant.*`, `grant.*`, `scim.*`,
/// `role.*`). `actor` nomme un compte, `tenant` une cible, `detail` la raison d'un break-glass : aucun
/// des trois ne sort sur stderr.
#[must_use = "un maillon du journal de contrôle NON INSCRIT doit être avoué par l'appelant qui affirme le geste, ou laissé nommément à l'aveu de la primitive"]
pub(crate) fn control_ledger_append(st: &AppState, kind: &str, actor: &str, tenant: &str, detail: &str) -> MaillonDeRegistre {
    let Some(cp) = st.tenants.control.as_ref() else {
        // Mode 0 : il n'y a pas de journal de contrôle. Rien n'est perdu, rien n'est inscrit non plus —
        // l'issue le dit sans rien écrire sur la sortie d'erreur.
        return MaillonDeRegistre::NonInscrit(CAUSE_SANS_PLAN_DE_CONTROLE.to_string());
    };
    let conn = cp.conn.lock();
    let ts = now();
    let prev = match control_ledger_prev_hash(&conn) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[control_ledger] WARN maillon '{kind}' NON écrit : hachage précédent ILLISIBLE ({e}) — l'écrire romprait la chaîne");
            return MaillonDeRegistre::NonInscrit(CAUSE_TETE_DE_CHAINE_ILLISIBLE.to_string());
        }
    };
    let hash = sha256_hex(format!("{prev}|{ts}|{kind}|{actor}|{tenant}|{detail}").as_bytes());
    // `P10.7-r` — LE MAILLON ET SON POINT DE CONTRÔLE SONT ÉCRITS ENSEMBLE OU PAS DU TOUT, sous un point de reprise
    // (`SAVEPOINT`) : un arrêt du processus entre les deux, ou un point que la base refuse, ne laisse plus un maillon
    // sans point — forme que le juge ne distingue pas d'une réécriture dont on a retiré le point, et qui tenait la
    // vérification en 2 pour toujours. Un point de reprise et non `BEGIN` : il s'imbrique dans une transaction déjà
    // ouverte sur cette connexion (il ne valide alors rien, la transaction englobante décide). La tête de chaîne est lue
    // AVANT de l'ouvrir : le premier énoncé sous le point de reprise est l'`INSERT`, qui prend le verrou d'écriture en
    // attendant comme avant, sans transaction de lecture préalable qu'une écriture concurrente rendrait périmée.
    if let Err(e) = conn.execute_batch(&format!("SAVEPOINT {POINT_DU_MAILLON_DE_CONTROLE}")) {
        eprintln!("[control_ledger] WARN maillon '{kind}' NON inscrit : la transaction qui doit porter le maillon et son point de contrôle ne s'ouvre pas ({e})");
        return MaillonDeRegistre::NonInscrit(CAUSE_MAILLON_NON_ECRIT.to_string());
    }
    let Err(non_ecrit) = ecrire_le_maillon_et_son_point(&conn, &cp.db_path, kind, ts, actor, tenant, detail, &prev, &hash) else {
        return MaillonDeRegistre::Inscrit;
    };
    // `ROLLBACK TO` puis `RELEASE` : ni le maillon ni son point ne sont conservés, et le point de reprise est fermé.
    let annulation = conn.execute_batch(&format!("ROLLBACK TO {POINT_DU_MAILLON_DE_CONTROLE}; RELEASE {POINT_DU_MAILLON_DE_CONTROLE}"));
    let (ligne, cause) = non_ecrit.ligne_et_cause();
    // L'ÉTAT APRÈS UN `ROLLBACK TO` REFUSÉ SE RELIT, IL NE SE SUPPOSE PAS. Sur une base pleine (`SQLITE_FULL`), une
    // erreur d'E/S ou un `RAISE(ROLLBACK)`, SQLite peut avoir déjà annulé TOUTE la transaction — le point de reprise et
    // une transaction englobante avec lui : `ROLLBACK TO` échoue alors (« no such savepoint ») et la connexion est
    // revenue en autocommit. Dire « le point de reprise reste ouvert » serait faux. Seule une connexion encore hors
    // autocommit porte un point de reprise ouvert (témoigné par un autorisateur de test qui refuse `ROLLBACK TO`).
    let toute_la_transaction_annulee = conn.is_autocommit();
    match annulation {
        Ok(()) => eprintln!("[control_ledger] WARN maillon '{kind}' NON inscrit : {ligne}"),
        Err(_) if toute_la_transaction_annulee => eprintln!(
            "[control_ledger] WARN maillon '{kind}' NON inscrit : {ligne} — la base a déjà annulé toute la transaction (englobante comprise) : ni le maillon ni son point ne sont écrits, aucun point de reprise ne reste ouvert"
        ),
        Err(e) => eprintln!(
            "[control_ledger] WARN maillon '{kind}' NON inscrit : {ligne} — ANNULATION REFUSÉE ({e}) : le point de reprise {POINT_DU_MAILLON_DE_CONTROLE} reste ouvert"
        ),
    }
    MaillonDeRegistre::NonInscrit(cause)
}

/// `P10.7-r` — le nom du point de reprise sous lequel un maillon du journal de contrôle et son point de contrôle sont
/// écrits ensemble.
pub(crate) const POINT_DU_MAILLON_DE_CONTROLE: &str = "maillon_du_journal_de_controle";

/// `P10.7-r` — LA CAUSE D'UN MAILLON ANNULÉ PARCE QUE SON POINT DE CONTRÔLE N'A PAS ÉTÉ POSÉ. Portée par l'aveu
/// `registre_sans_maillon` des gestes et par le compte des accès opérateur non tracés ; phrase fixe, sans texte du
/// moteur.
pub(crate) const CAUSE_POINT_DE_CONTROLE_NON_POSE: &str =
    "le point de contrôle signé du maillon n'a pas été posé : le maillon est annulé avec lui";

/// `P10.7-r` — pourquoi un maillon n'est pas inscrit, sous le point de reprise ouvert. Chaque issue garde sa ligne de
/// journal et sa cause ; l'annulation est faite par l'appelant, une seule fois, pour toutes.
enum MaillonNonEcrit {
    /// L'`INSERT` du maillon a écrit un autre nombre de lignes qu'une.
    Compte(usize),
    /// L'`INSERT` du maillon a été refusé.
    Refuse(rusqlite::Error),
    /// Le point de contrôle du maillon n'a pas été posé (le détail dit pourquoi) : le maillon ne reste pas sans lui.
    PointNonPose(String),
    /// La validation (`RELEASE`) du point de reprise a été refusée.
    NonValide(rusqlite::Error),
}

impl MaillonNonEcrit {
    /// La fin de la ligne de journal (après « NON inscrit : ») et la cause que porte l'issue. Les deux premières lignes
    /// sont celles d'avant, à l'octet.
    fn ligne_et_cause(self) -> (String, String) {
        match self {
            Self::Compte(n) => (format!("{n} ligne(s) écrite(s) au lieu d'une"), format!("{n} ligne(s) écrite(s) au lieu d'une")),
            Self::Refuse(e) => (format!("l'écriture n'a pas eu lieu ({e})"), CAUSE_MAILLON_NON_ECRIT.to_string()),
            Self::PointNonPose(detail) => (
                format!("son point de contrôle n'a pas été posé ({detail}) — le maillon est annulé avec lui"),
                CAUSE_POINT_DE_CONTROLE_NON_POSE.to_string(),
            ),
            Self::NonValide(e) => (
                format!("la transaction qui porte le maillon et son point de contrôle n'a pas été validée ({e}) — ni l'un ni l'autre n'est écrit"),
                CAUSE_MAILLON_NON_ECRIT.to_string(),
            ),
        }
    }
}

/// `P10.7-r` — sous le point de reprise déjà ouvert : l'`INSERT` du maillon, son point de contrôle, puis la validation.
/// L'ÉCRITURE EST COMPTÉE, comme celle du journal voisin : l'énoncé n'a aucune clause de conflit, il pose UNE ligne ou
/// il échoue. Le bras du compte inattendu existe pour que le silence ne redevienne pas le comportement par défaut le jour
/// où l'énoncé en gagnerait une.
#[allow(clippy::too_many_arguments)]
fn ecrire_le_maillon_et_son_point(
    conn: &Connection,
    chemin: &str,
    kind: &str,
    ts: i64,
    actor: &str,
    tenant: &str,
    detail: &str,
    prev: &str,
    hash: &str,
) -> Result<(), MaillonNonEcrit> {
    match conn.execute(
        "INSERT INTO control_ledger(ts,kind,actor,tenant,detail,prev_hash,hash) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![ts, kind, actor, tenant, detail, prev, hash],
    ) {
        Ok(1) => {
            let ledger_id = conn.last_insert_rowid();
            ancrer_le_maillon_de_controle(conn, chemin, kind, ledger_id, hash)?;
            conn.execute_batch(&format!("RELEASE {POINT_DU_MAILLON_DE_CONTROLE}")).map_err(MaillonNonEcrit::NonValide)
        }
        Ok(n) => Err(MaillonNonEcrit::Compte(n)),
        Err(e) => Err(MaillonNonEcrit::Refuse(e)),
    }
}

/// `P10.20-z` — LA CAUSE D'UN MAILLON QUI NE PEUT PAS ÊTRE INSCRIT FAUTE DE JOURNAL (mode 0).
pub(crate) const CAUSE_SANS_PLAN_DE_CONTROLE: &str = "aucun plan de contrôle : mode mono-tenant, le journal de contrôle n'existe pas";

/// `P10.20-z` — CE QU'UNE RÉPONSE DIT QUAND LE GESTE D'ADMINISTRATION A EU LIEU ET QUE SA LIGNE MANQUE
/// AU JOURNAL DE CONTRÔLE. Elle ne propose pas de recommencer : refaire le geste ne comble pas le trou,
/// et la vérification de la chaîne ne le verra pas (le maillon suivant s'accroche au dernier présent).
pub(crate) const CAUSE_GESTE_SANS_TRACE_DE_CONTROLE: &str =
    "TRACE MANQUANTE : le geste d'administration a bien eu lieu, mais le journal du plan de contrôle n'a \
     pas pris la ligne qui l'atteste — ce changement restera sans preuve d'audit, et la vérification de la \
     chaîne ne signalera pas ce trou. Refaire le geste ne le comble pas : signalez-le.";

/// `P10.20-z` — POSE L'AVEU D'UN MAILLON DE CONTRÔLE MANQUANT À CÔTÉ D'UN SUCCÈS, sous la clé que les
/// gestes du journal voisin emploient déjà (`registre_sans_maillon`) : une surface n'a qu'un nom à
/// chercher. Rien n'est ajouté sur le chemin nominal — le corps y ressort byte-identique.
pub(crate) fn avouer_le_maillon_de_controle_manquant(corps: &mut Value, maillon: &MaillonDeRegistre) {
    if let Some(cause) = maillon.cause_de_non_inscription() {
        corps[CLE_REGISTRE_SANS_MAILLON] = json!(format!("{CAUSE_GESTE_SANS_TRACE_DE_CONTROLE} ({cause})"));
    }
}

/// `P10.21-g` — CE QU'UNE ÉCRITURE DU PLAN DE CONTRÔLE A FAIT, LU AVANT QU'UNE LIGNE DE CONTRÔLE NE
/// L'AFFIRME. Les gestes d'administration (bascule de suspension, retrait de droit, pose et retrait de
/// rôle, premier administrateur d'un tenant) écrivaient sous `let _ =` puis posaient au journal de
/// contrôle une ligne qui attestait l'écriture : une base qui refusait l'`UPDATE` laissait le tenant
/// actif, le droit en place ou le rôle absent, pendant que la trace tamper-evident disait le contraire
/// et que la réponse confirmait le geste.
///
/// TROIS ISSUES, PAS DEUX. `execute` rend un compte de lignes : « la base a refusé » et « aucune ligne
/// ne correspondait » ne sont PAS le même fait, et les confondre (`unwrap_or(0)`) désigne la mauvaise
/// cause à l'exploitant — un rôle « introuvable » alors que la base était en lecture seule.
///
/// Un classement du `Result`, et rien d'autre : l'énoncé SQL reste écrit au site, jamais transporté
/// comme une donnée (l'arbitrage de `P10.20-w` contre un fabricant partagé « écriture puis fait »).
#[derive(Debug)]
pub(crate) enum EcritureDuPlanDeControle {
    /// Au moins une ligne est écrite.
    Ecrite,
    /// L'énoncé a été exécuté et n'a touché aucune ligne : la cible n'existe pas (ou plus).
    AucuneLigne,
    /// La base n'a pas pris l'écriture ; la cause du moteur est portée.
    Refusee(String),
}

impl From<rusqlite::Result<usize>> for EcritureDuPlanDeControle {
    fn from(ecriture: rusqlite::Result<usize>) -> Self {
        match ecriture {
            Ok(0) => Self::AucuneLigne,
            Ok(_) => Self::Ecrite,
            Err(e) => Self::Refusee(e.to_string()),
        }
    }
}

/// `P10.21-g` — LE REFUS D'UN GESTE D'ADMINISTRATION DONT L'ÉCRITURE N'A PAS EU LIEU : 503, la cause du
/// geste d'abord, celle du moteur entre parenthèses. Rien n'est posé au journal de contrôle ni dans la
/// base du tenant, et le geste est rejouable tel quel.
pub(crate) fn refuser_le_geste_non_ecrit(cause_du_geste: &str, cause_du_moteur: &str) -> Response {
    err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{cause_du_geste} ({cause_du_moteur})"))
}

/// `P10.7-p` — LE VÉRIFICATEUR DE LA CHAÎNE DU JOURNAL DU CONTROL-PLANE : la moitié LECTURE, celle qui
/// manquait. `P10.7-o` a fermé la moitié ÉCRITURE (le démon ne CRÉE plus de maillon orphelin) ; rien
/// n'attrapait une rupture arrivée AUTREMENT — écriture SQL directe sur le fichier, restauration
/// partielle, maillon supprimé, détail altéré. Jusqu'ici le SEUL code qui recalculait cette chaîne était
/// un test.
///
/// LA LOI EST CELLE DU JOURNAL VOISIN (`verify_ledger_conn`, cf. `ledger.rs`), TRANSPOSÉE — DEUX
/// ANCRAGES, et CHACUN porte SEUL une classe d'altération que l'autre ne voit pas (mesuré par mutation
/// le 2026-08-31 : relâcher l'un fait tomber un témoin nommé, relâcher l'autre en fait tomber un autre) :
///  1. CHAÎNAGE — le `prev_hash` déclaré par le maillon doit être le `hash` du maillon précédent. C'est
///     le SEUL ancrage qui lise la colonne `prev_hash` : sans lui, effacer cette colonne entière d'un
///     `UPDATE` (restauration partielle, main sur le fichier) passerait inaperçu, puisque le recalcul
///     ci-dessous n'utilise jamais cette colonne mais la valeur COURANTE de la chaîne ;
///  2. RECALCUL — le `hash` stocké doit valoir `sha256(prev|ts|kind|actor|tenant|detail)`. C'est le SEUL
///     ancrage qui lise le CONTENU : sans lui, altérer le `detail` d'un accès break-glass sans toucher
///     aux deux colonnes de chaînage passerait inaperçu.
///
/// CE QUI DIFFÈRE DU VOISIN, ET AUCUN DES TROIS N'EST UN CHOIX DE STYLE :
///  - la PRÉIMAGE porte SIX champs et non quatre : le control-plane journalise `actor` et `tenant`, que
///    le journal tenant n'a pas. La FORME du chaînage, elle, est identique (colonnes `prev_hash`/`hash`,
///    parcours `ORDER BY id`, origine accrochée à la chaîne vide) ;
///  - AUCUNE vérification de signature DANS CE CŒUR : depuis `P10.7-r` les points de contrôle signés de
///    ce journal vivent dans leur propre table (`control_checkpoint`) et sont jugés À PART, par
///    `verifier_l_ancrage_du_journal_de_controle`, une fois la chaîne lue intègre. Ce cœur garde son
///    contrat (cohérence interne) et ses appelants ; c'est `verdict_de_verify_control` qui assemble ;
///  - UN MAILLON ILLISIBLE N'EST PAS UN MAILLON ABSENT, et c'est le point où transposer verbatim aurait
///    importé un défaut. Le vérificateur voisin aplatit ses lignes : une ligne dont une colonne ne se
///    convertit pas est SILENCIEUSEMENT retirée du scan. Mesuré le 2026-08-31 sur la table `ledger` —
///    trois maillons, le hachage du DERNIER remplacé par un blob : la réponse passe de « 3 entrées,
///    aucune rupture » à « 2 entrées, aucune rupture », un verdict d'intégrité rendu sur une chaîne
///    amputée, sans un mot. ICI toute ligne illisible rend `Err` : pas de verdict du tout.
///
/// RENVOIE `(maillons INTACTS, id du premier maillon en rupture)`. `Ok(_, None)` signifie « chaîne LUE
/// ENTIÈREMENT et intègre » et rien d'autre. `Err` = AUCUN verdict (table absente, clé
/// `PLUME_CONTROL_KEY` absente/incorrecte, colonne d'un type inattendu) — jamais « vérifié ».
///
/// ARMÉ LE 2026-08-31 PAR LA SOUS-COMMANDE `verify-control` DU BINAIRE. Il ne l'était pas quand ce
/// moteur a été écrit, et le marqueur de code mort le disait : **un instrument correct que personne
/// ne peut jouer est un REMÈDE NON ARMÉ**, exactement le défaut qu'une garde de ce dépôt poursuit —
/// et le loger dans un instrument d'INTÉGRITÉ aurait été le pire endroit possible.
///
/// LA TROISIÈME SORTIE EST CE QUI DISTINGUE CE VERDICT D'UNE OPINION, et elle existe pour une raison
/// MESURÉE : le vérificateur du journal voisin RETIRE SILENCIEUSEMENT du scan toute ligne illisible,
/// et rend « aucune rupture » sur une chaîne AMPUTÉE — trois maillons en base, deux lus, verdict
/// intègre. Celui-ci refuse : une ligne illisible rend `Err`, l'appelant sort sur un code distinct,
/// et l'exploitant apprend qu'AUCUN verdict n'a été rendu plutôt que d'en lire un faux.
pub(crate) fn control_ledger_verify_conn(conn: &Connection) -> Result<(usize, Option<i64>), String> {
    let mut stmt = conn
        .prepare("SELECT id,ts,kind,actor,tenant,detail,prev_hash,hash FROM control_ledger ORDER BY id")
        .map_err(|e| format!("lecture control_ledger (table absente ? clé PLUME_CONTROL_KEY manquante/incorrecte ?): {e}"))?;
    let lignes = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })
        .map_err(|e| format!("scan control_ledger: {e}"))?;
    let mut prev = String::new();
    let mut intacts = 0usize;
    for ligne in lignes {
        // UN MAILLON QU'ON NE SAIT PAS LIRE ARRÊTE TOUT. Le laisser tomber du scan rendrait un verdict
        // d'intégrité sur une chaîne amputée — le pire endroit où loger cette tolérance.
        let (id, ts, kind, actor, tenant, detail, prev_hash, hash) = ligne.map_err(|e| {
            format!("maillon #{} ILLISIBLE ({e}) — la chaîne n'a pas pu être lue entièrement : AUCUN verdict", intacts + 1)
        })?;
        let recalcul = sha256_hex(format!("{prev}|{ts}|{kind}|{actor}|{tenant}|{detail}").as_bytes());
        if prev_hash != prev || recalcul != hash {
            return Ok((intacts, Some(id)));
        }
        intacts += 1;
        prev = hash;
    }
    Ok((intacts, None))
}

// =====================================================================================
// `P10.7-r` — L'ANCRE HORS FICHIER DU JOURNAL DE CONTRÔLE
// =====================================================================================
//
// CE QUI MANQUAIT, MESURÉ AVANT D'ÉCRIRE : supprimer des maillons de `control_ledger` puis RE-CHAÎNER le reste
// (recalculer `prev_hash`/`hash` de chaque maillon suivant) rendait `verify-control` VERT — le chaînage prouve la
// cohérence interne, jamais l'absence de réécriture. Le journal voisin a la parade : des points de contrôle SIGNÉS
// par la clé du registre, vérifiés contre la clé publique ÉPINGLÉE hors bande (`PLUME_LEDGER_PUBKEY`). C'est le
// MÊME mécanisme, réutilisé tel quel — même clé (`ledger::ledger_key`), même épingle
// (`ledger::ledger_pinned_pubkey`) — et AUCUN levier neuf.
//
// UN POINT PAR MAILLON, ET LE JUGE L'EXIGE. Chaque append pose le point de SON maillon : un maillon sans point propre
// n'est jamais « couvert » par un point plus récent. La règle plus lâche — un maillon couvert par n'importe quel point
// postérieur — laissait blanchir une réécriture : supprimer un maillon, re-chaîner la suite, retirer les points de la
// queue, puis attendre l'écriture légitime suivante, que le démon signe sur la tête RÉÉCRITE ; le dernier point
// concordait, et le verdict rendait 0. Sous la règle stricte, les maillons re-chaînés n'ont plus de point propre que
// leur empreinte neuve vérifie : code 2, nommé (`MaillonsNonAncres`).
//
// CE QUE L'ANCRE NE PEUT PAS FAIRE, ET C'EST DIT PLUTÔT QUE PROMIS : la table des points de contrôle vit dans le même
// fichier. Qui y écrit peut retirer la QUEUE du journal ET les points de contrôle qui la couvrent : chaque maillon
// restant garde son point. Cette troncature-là ne se voit que contre une COPIE extérieure — d'où l'export qui porte les
// points de contrôle de sa tranche, et sa vérification hors ligne. Et un maillon écrit SANS point (base antérieure à
// la table, clé absente à l'écriture) ne sera jamais ancré : la vérification de cette base rend 2 tant qu'il y figure
// — il n'existe aucun moyen de distinguer, dans le fichier, un tel maillon d'un maillon réécrit dont le point a été
// retiré. Un point que la base REFUSE, ou un arrêt du processus entre le maillon et son point, n'en laisse plus : les
// deux sont écrits sous un même point de reprise (`control_ledger_append`), et le maillon est annulé avec son point.

/// Les clés de signature, par chemin de plan de contrôle. Posées par le serveur après l'ouverture du plan de contrôle
/// (`state::armer_la_signature_du_plan_de_controle` : clé du registre, ou rien) — jamais par l'ouverture elle-même, que
/// la sous-commande `scim-token` emprunte aussi ; un plan de contrôle sans entrée n'a pas de clé, et chaque maillon
/// inscrit le DIT. Un registre par chemin
/// plutôt qu'un champ de `ControlPlane` : la structure est construite en littéral par de nombreux témoins.
static SIGNATAIRES_DU_JOURNAL_DE_CONTROLE: std::sync::OnceLock<Mutex<HashMap<String, ed25519_dalek::SigningKey>>> = std::sync::OnceLock::new();

fn signataires_du_journal_de_controle() -> &'static Mutex<HashMap<String, ed25519_dalek::SigningKey>> {
    SIGNATAIRES_DU_JOURNAL_DE_CONTROLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Pose (ou retire, sur `None`) la clé qui signe les points de contrôle du plan de contrôle situé à `chemin`.
pub(crate) fn armer_la_signature_du_journal_de_controle(chemin: &str, cle: Option<ed25519_dalek::SigningKey>) {
    let mut signataires = signataires_du_journal_de_controle().lock();
    match cle {
        Some(cle) => {
            signataires.insert(chemin.to_string(), cle);
        }
        None => {
            signataires.remove(chemin);
        }
    }
}

/// Le domaine du message signé : une signature d'un point de contrôle de CE journal ne se rejoue pas comme celle
/// d'un point de contrôle du journal voisin (même clé, qui y signe une tête nue).
pub(crate) const DOMAINE_DU_POINT_DE_CONTROLE_DE_CONTROLE: &str = "plume-control-ledger-checkpoint-v1";

/// CE QUE SIGNE UN POINT DE CONTRÔLE : le domaine, l'identifiant du maillon et son hachage. L'identifiant y est pour
/// qu'un point de contrôle valide ne puisse pas être DÉPLACÉ sur un autre maillon.
pub(crate) fn message_du_point_de_controle(ledger_id: i64, ledger_hash: &str) -> String {
    format!("{DOMAINE_DU_POINT_DE_CONTROLE_DE_CONTROLE}|{ledger_id}|{ledger_hash}")
}

/// Pose le point de contrôle signé du maillon que `control_ledger_append` vient d'écrire, sous le même point de reprise.
/// Trois issues dites :
///  - posé : le maillon et son point seront validés ensemble ;
///  - AUCUNE CLÉ de signature : le maillon reste écrit SANS ancre — décision inchangée de `P10.7-r` (un plan de contrôle
///    sans clé du registre garde son journal) ; la sortie d'erreur le dit par le seul `kind` (vocabulaire fermé, comme
///    l'aveu de la primitive), et la vérification dira la tête de chaîne non ancrée ;
///  - la base NE PREND PAS la ligne (refus, ou aucune ligne écrite) : `Err`, et le maillon est ANNULÉ avec son point —
///    un maillon sans point serait indiscernable, pour le juge, d'une réécriture dont on a retiré le point.
fn ancrer_le_maillon_de_controle(conn: &Connection, chemin: &str, kind: &str, ledger_id: i64, ledger_hash: &str) -> Result<(), MaillonNonEcrit> {
    use ed25519_dalek::Signer;
    let Some(cle) = signataires_du_journal_de_controle().lock().get(chemin).cloned() else {
        eprintln!("[control_ledger] WARN point de contrôle NON posé après le maillon '{kind}' : aucune clé de signature du registre — la vérification dira la tête de chaîne NON ANCRÉE");
        return Ok(());
    };
    let sig = cle.sign(message_du_point_de_controle(ledger_id, ledger_hash).as_bytes());
    match conn.execute(
        "INSERT INTO control_checkpoint(ts,ledger_id,ledger_hash,sig,pubkey) VALUES(?1,?2,?3,?4,?5)",
        params![now(), ledger_id, ledger_hash, hex_encode(&sig.to_bytes()), hex_encode(cle.verifying_key().as_bytes())],
    ) {
        Ok(1) => Ok(()),
        Ok(n) => Err(MaillonNonEcrit::PointNonPose(format!("{n} ligne(s) écrite(s) au lieu d'une"))),
        Err(e) => Err(MaillonNonEcrit::PointNonPose(format!("l'écriture n'a pas eu lieu ({e})"))),
    }
}

/// Un point de contrôle tel qu'il est lu — dans la base ou dans une copie exportée. `nom` le désigne dans une phrase
/// (`#3` pour une ligne de la base, `de la ligne 7` pour une ligne de copie).
#[derive(Debug, Clone)]
pub(crate) struct PointDeControleDuJournal {
    pub(crate) nom: String,
    pub(crate) ledger_id: i64,
    pub(crate) ledger_hash: String,
    pub(crate) sig: String,
}

/// CE QUE L'ANCRE DIT D'UNE CHAÎNE DÉJÀ LUE INTÈGRE. Six issues, chacune sa phrase et son code de sortie
/// (`phrase_de_l_ancrage`) ; aucune n'est un « intègre » par défaut.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AncrageDuJournalDeControle {
    /// Aucun maillon, aucun point de contrôle : il n'y a rien à ancrer.
    RienAAncrer,
    /// Chaque point de contrôle est signé par la clé épinglée et concorde avec la chaîne, et CHAQUE maillon a le sien.
    Ancree { points: usize },
    /// Aucune clé publique épinglée : une signature ne prouverait rien (qui réécrit peut re-signer de SA clé).
    CleNonEpinglee,
    /// Les points de contrôle concordent, mais les derniers maillons — tous postérieurs au dernier maillon attesté —
    /// n'ont pas de point.
    TeteNonAncree { dernier_ancre: Option<i64>, non_couverts: usize },
    /// Les points de contrôle concordent, mais des maillons ANTÉRIEURS au dernier maillon attesté n'ont pas leur propre
    /// point : la forme que laisse une réécriture blanchie par une écriture légitime (cf. l'en-tête de cette section).
    MaillonsNonAncres { premier: i64, non_couverts: usize, dernier_ancre: i64 },
    /// Un point de contrôle n'est pas signé par la clé épinglée, ou contredit la chaîne : réécriture.
    Reecrit(String),
}

fn signe_par_la_cle_epinglee(point: &PointDeControleDuJournal, epinglee: &[u8; 32]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Some(octets) = hex_decode(&point.sig) else { return false };
    let Ok(sig) = <[u8; 64]>::try_from(octets) else { return false };
    let Ok(cle) = VerifyingKey::from_bytes(epinglee) else { return false };
    cle.verify(message_du_point_de_controle(point.ledger_id, &point.ledger_hash).as_bytes(), &Signature::from_bytes(&sig)).is_ok()
}

/// LE JUGEMENT, PUR : `maillons` = (id, hash) de la chaîne déjà lue intègre, `points` = les points de contrôle lus,
/// `epinglee` = la clé publique de confiance. La signature est vérifiée contre la clé ÉPINGLÉE et elle seule — la
/// clé publique écrite à côté de la signature n'est jamais crue. Un point de contrôle qui atteste un maillon absent,
/// ou une empreinte que ce maillon ne porte plus, accuse une réécriture faite APRÈS sa signature.
pub(crate) fn juger_l_ancrage_du_journal_de_controle(
    maillons: &[(i64, String)],
    points: &[PointDeControleDuJournal],
    epinglee: Option<&[u8; 32]>,
) -> AncrageDuJournalDeControle {
    if maillons.is_empty() && points.is_empty() {
        return AncrageDuJournalDeControle::RienAAncrer;
    }
    let Some(epinglee) = epinglee else {
        return AncrageDuJournalDeControle::CleNonEpinglee;
    };
    let par_id: HashMap<i64, &str> = maillons.iter().map(|(id, h)| (*id, h.as_str())).collect();
    let mut dernier_ancre: Option<i64> = None;
    for point in points {
        if !signe_par_la_cle_epinglee(point, epinglee) {
            return AncrageDuJournalDeControle::Reecrit(format!("le point de contrôle {} n'est pas signé par la clé épinglée", point.nom));
        }
        match par_id.get(&point.ledger_id) {
            None => {
                return AncrageDuJournalDeControle::Reecrit(format!(
                    "le point de contrôle signé {} atteste le maillon #{}, que la chaîne vérifiée ne porte pas",
                    point.nom, point.ledger_id
                ))
            }
            Some(hash) if *hash != point.ledger_hash => {
                return AncrageDuJournalDeControle::Reecrit(format!(
                    "le point de contrôle signé {} atteste pour le maillon #{} une empreinte que la chaîne vérifiée ne porte plus",
                    point.nom, point.ledger_id
                ))
            }
            Some(_) => {}
        }
        dernier_ancre = Some(dernier_ancre.map_or(point.ledger_id, |d| d.max(point.ledger_id)));
    }
    // UN POINT PAR MAILLON : un maillon n'est attesté que par SON point, jamais par un point plus récent. Compté sur les
    // identifiants DISTINCTS : une copie qui répète une tranche à l'identique ne double pas ses maillons non ancrés.
    let attestes: std::collections::HashSet<i64> = points.iter().map(|p| p.ledger_id).collect();
    let sans_point: Vec<i64> = par_id.keys().copied().filter(|id| !attestes.contains(id)).collect();
    let Some(&premier) = sans_point.iter().min() else {
        return AncrageDuJournalDeControle::Ancree { points: points.len() };
    };
    let non_couverts = sans_point.len();
    match dernier_ancre {
        Some(dernier_ancre) if premier < dernier_ancre => AncrageDuJournalDeControle::MaillonsNonAncres { premier, non_couverts, dernier_ancre },
        _ => AncrageDuJournalDeControle::TeteNonAncree { dernier_ancre, non_couverts },
    }
}

/// L'ANCRE LUE SUR LA BASE. Les points de contrôle sont lus AVANT les maillons, et l'ordre compte : un point de
/// contrôle est écrit après son maillon, donc tout point lu désigne un maillon déjà écrit, que la seconde lecture
/// verra — une écriture concurrente ne peut produire qu'une tête non ancrée, jamais une fausse accusation. Toute
/// ligne que la lecture ne rend pas -> `Err` : AUCUN verdict.
pub(crate) fn verifier_l_ancrage_du_journal_de_controle(conn: &Connection, epinglee: Option<&[u8; 32]>) -> Result<AncrageDuJournalDeControle, String> {
    let mut stmt = conn
        .prepare("SELECT id,ledger_id,ledger_hash,sig FROM control_checkpoint ORDER BY id")
        .map_err(|e| format!("lecture des points de contrôle du journal de contrôle : {e}"))?;
    let points = stmt
        .query_map([], |r| {
            Ok(PointDeControleDuJournal { nom: format!("#{}", r.get::<_, i64>(0)?), ledger_id: r.get(1)?, ledger_hash: r.get(2)?, sig: r.get(3)? })
        })
        .and_then(|it| it.collect::<rusqlite::Result<Vec<_>>>())
        .map_err(|e| format!("point de contrôle ILLISIBLE ({e}) — les points de contrôle n'ont pas pu être lus entièrement"))?;
    let mut stmt = conn
        .prepare("SELECT id,hash FROM control_ledger ORDER BY id")
        .map_err(|e| format!("lecture du journal de contrôle : {e}"))?;
    let maillons = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .and_then(|it| it.collect::<rusqlite::Result<Vec<_>>>())
        .map_err(|e| format!("maillon ILLISIBLE ({e}) — la chaîne n'a pas pu être relue entièrement"))?;
    Ok(juger_l_ancrage_du_journal_de_controle(&maillons, &points, epinglee))
}

/// LA PHRASE ET LE CODE DE SORTIE D'UNE ANCRE, pour la base comme pour une copie. `0` = intègre ET ancrée (ou rien à
/// ancrer) · `1` = réécriture nommée · `2` = AUCUN verdict d'ancrage (clé non épinglée, maillon sans son point).
/// `ok` et `compromis` sont les préfixes du sujet (« control_ledger OK » / « INTÉGRITÉ COMPROMISE » pour la base).
pub(crate) fn phrase_de_l_ancrage(n: usize, ancrage: &AncrageDuJournalDeControle, ok: &str, compromis: &str) -> (i32, String) {
    match ancrage {
        AncrageDuJournalDeControle::RienAAncrer => (0, format!("{ok} : {n} entrée(s) chaînées intègres, chaîne lue entièrement ; journal vierge, rien à ancrer")),
        AncrageDuJournalDeControle::Ancree { points } => (
            0,
            format!("{ok} : {n} entrée(s) chaînées intègres, chaîne lue entièrement ; tête ancrée, {points} point(s) de contrôle signés par la clé épinglée"),
        ),
        AncrageDuJournalDeControle::CleNonEpinglee => (
            2,
            format!(
                "ANCRE NON VÉRIFIÉE : {n} entrée(s) chaînées intègres, mais aucune clé publique n'est épinglée (PLUME_LEDGER_PUBKEY) — \
                 sans elle, une chaîne réécrite puis re-signée se lirait intègre : aucun verdict d'ancrage n'est rendu"
            ),
        ),
        AncrageDuJournalDeControle::TeteNonAncree { dernier_ancre, non_couverts } => {
            let depuis = match dernier_ancre {
                Some(id) => format!("après le maillon #{id}"),
                None => "depuis l'origine".to_string(),
            };
            (
                2,
                format!(
                    "TÊTE NON ANCRÉE : {n} entrée(s) chaînées intègres, mais {non_couverts} maillon(s) {depuis} ne sont couverts par aucun \
                     point de contrôle signé — une suppression suivie d'un re-chaînage n'y serait pas vue : aucun verdict d'ancrage n'est rendu"
                ),
            )
        }
        AncrageDuJournalDeControle::MaillonsNonAncres { premier, non_couverts, dernier_ancre } => (
            2,
            format!(
                "MAILLONS NON ANCRÉS : {n} entrée(s) chaînées intègres, mais {non_couverts} maillon(s), dès le maillon #{premier}, n'ont pas \
                 leur propre point de contrôle signé alors que le maillon #{dernier_ancre} en a un — une suppression suivie d'un re-chaînage \
                 puis d'une écriture légitime y serait blanchie : aucun verdict d'ancrage n'est rendu"
            ),
        ),
        AncrageDuJournalDeControle::Reecrit(raison) => (1, format!("{compromis} : {raison} — la chaîne a été réécrite après sa signature")),
    }
}

/// CE QUE `verify-control` REND : un code de sortie et UNE phrase, calculés ici pour être éprouvés sans lancer le
/// binaire. La chaîne d'abord (contrat de `control_ledger_verify_conn`, phrases d'avant à l'octet pour la lecture
/// impossible et la rupture), l'ancre ensuite — une rupture NOMMÉE reste le verdict le plus fort et passe toujours.
pub(crate) fn verdict_de_verify_control(conn: &Connection, epinglee: Option<&[u8; 32]>) -> (i32, String) {
    match control_ledger_verify_conn(conn) {
        Err(e) => (
            2,
            format!("VERDICT IMPOSSIBLE : la chaîne du plan de contrôle n'a pas pu être lue ENTIÈREMENT ({e}) — aucun verdict n'est rendu sur une chaîne partiellement lue"),
        ),
        Ok((n, Some(id))) => (1, format!("INTÉGRITÉ COMPROMISE : rupture de chaîne du plan de contrôle à l'entrée #{id} ({n} entrée(s) intègres avant elle)")),
        Ok((n, None)) => match verifier_l_ancrage_du_journal_de_controle(conn, epinglee) {
            Err(e) => (2, format!("VERDICT IMPOSSIBLE : {n} entrée(s) chaînées intègres, mais l'ancre n'a pas pu être lue ({e}) — aucun verdict d'ancrage n'est rendu")),
            Ok(ancrage) => phrase_de_l_ancrage(n, &ancrage, "control_ledger OK", "INTÉGRITÉ COMPROMISE"),
        },
    }
}

/// LA SOUS-COMMANDE `verify-control`, hors de `main` pour être jouée par ses témoins : `main` lui passe le chemin du
/// plan de contrôle, sa clé et la clé publique épinglée, imprime la phrase et sort sur le code. Sans argument, la base
/// (ouverture impossible : phrase d'avant à l'octet) ; avec `--export <f> [--prev <hash>]`, une copie téléchargée, hors
/// ligne, sans ouvrir la base (lignes vides écartées, comme `ledger-verify-export`). Des arguments qu'elle ne comprend
/// pas sortent en 2 avec l'usage, SANS rien vérifier (`lire_la_cible_de_verify_control`).
pub(crate) fn commande_verify_control(args: &[String], chemin: &str, cle: Option<&str>, epinglee: Option<&[u8; 32]>) -> (i32, String) {
    match lire_la_cible_de_verify_control(args) {
        Err(raison) => (2, format!("{USAGE_DE_VERIFY_CONTROL} — {raison} : aucun verdict")),
        Ok(CibleDeVerifyControl::Copie { fichier, prev }) => match std::fs::read_to_string(&fichier) {
            Err(e) => (2, format!("VERDICT IMPOSSIBLE : la copie ne se lit pas ({fichier}) : {e}")),
            Ok(contenu) => {
                let lignes: Vec<String> = contenu.lines().filter(|l| !l.trim().is_empty()).map(String::from).collect();
                crate::governance::verdict_hors_ligne_de_la_copie_du_journal_de_controle(&lignes, &prev, epinglee)
            }
        },
        Ok(CibleDeVerifyControl::Base) => match crate::db_open::open_db_keyed_without_schema_contract(chemin, cle) {
            Err(e) => (2, format!("VERDICT IMPOSSIBLE : le plan de contrôle ne s'ouvre pas ({chemin}) : {e}")),
            Ok(conn) => verdict_de_verify_control(&conn, epinglee),
        },
    }
}

/// `P10.7-r` — l'usage de `verify-control`, rendu (code 2) quand ses arguments ne se comprennent pas.
pub(crate) const USAGE_DE_VERIFY_CONTROL: &str = "usage : plume-daemon verify-control [--export <fichier> [--prev <hash>]]";

/// Ce que `verify-control` vérifie, lu sur ses arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CibleDeVerifyControl {
    /// Aucun argument : la base du plan de contrôle.
    Base,
    /// `--export <fichier> [--prev <hash>]` : une copie exportée (`prev` vide = la copie part de l'origine).
    Copie { fichier: String, prev: String },
}

/// `P10.7-r` — LES ARGUMENTS DE `verify-control`, LUS EN ENTIER. La lecture d'avant (`flag_val`) rendait « absent » pour
/// un `--export` sans valeur, et prenait le drapeau suivant pour sa valeur : la sous-commande vérifiait alors la BASE à
/// la place de la copie demandée et pouvait sortir en 0 — un script qui ne lit que le code croyait la copie vérifiée,
/// alors qu'elle est le seul moyen de voir une troncature de queue. Comme `ledger-verify-export` : `--export` sans
/// fichier ou suivi d'un drapeau, `--prev` sans hachage ou sans `--export`, un drapeau répété, et tout autre argument
/// (un chemin nu, un drapeau inconnu) sont refusés, avec leur raison.
pub(crate) fn lire_la_cible_de_verify_control(args: &[String]) -> Result<CibleDeVerifyControl, String> {
    let mut fichier: Option<String> = None;
    let mut prev: Option<String> = None;
    let mut reste = args.iter().skip(2);
    while let Some(argument) = reste.next() {
        let (place, attendu) = match argument.as_str() {
            "--export" => (&mut fichier, "un fichier"),
            "--prev" => (&mut prev, "un hachage"),
            _ => return Err(format!("argument non compris « {argument} »")),
        };
        if place.is_some() {
            return Err(format!("« {argument} » donné deux fois"));
        }
        match reste.next() {
            Some(valeur) if !valeur.starts_with('-') => *place = Some(valeur.clone()),
            _ => return Err(format!("« {argument} » attend {attendu}")),
        }
    }
    match (fichier, prev) {
        (None, None) => Ok(CibleDeVerifyControl::Base),
        (None, Some(_)) => Err("« --prev » ne s'emploie qu'avec « --export »".to_string()),
        (Some(fichier), prev) => Ok(CibleDeVerifyControl::Copie { fichier, prev: prev.unwrap_or_default() }),
    }
}

/// #2b (D3/R9) — ÉMISSION STRUCTURELLE du marqueur d'accès opérateur cross-tenant (appelée par auth_guard,
/// JAMAIS un handler séparé -> impossible à contourner). DEUX journaux :
///  (a) control_ledger (`superadmin.read`|`superadmin.write`) : à CHAQUE accès (audit opérateur complet) ;
///  (b) event `source='plume-operator-access'` DANS la base du tenant VISITÉ (le client le voit lui-même) —
///      NON DÉSACTIVABLE. Lecture : DEBOUNCÉ (1 / OPERATOR_ACCESS_DEBOUNCE_S par (superadmin,tenant)) pour ne
///      pas flooder ; break-glass (write) : FORCÉ + sévérité élevée. La donnée reste tenant-locale (isolation).
///
/// `P10.21-p` — LES DEUX ÉCRITURES ONT LIEU AVANT LE GESTIONNAIRE, et l'issue dit si l'accès en garde au
/// moins une preuve. Le garde d'authentification REFUSE l'accès quand il n'en garde aucune (décision
/// d'exploitation : un accès aux données d'un autre tenant sans aucune trace est indétectable après coup) ;
/// la perte d'une seule des deux reste comptée (`acces_operateur_non_traces`) et l'accès passe.
#[must_use = "un accès cross-tenant sans AUCUNE trace doit être refusé par l'appelant avant d'être servi"]
pub(crate) fn emit_operator_access(st: &AppState, superadmin: &str, tenant: &str, write: bool, reason: Option<&str>) -> TraceDAccesOperateur {
    let reason = reason.map(str::trim).filter(|r| !r.is_empty()).unwrap_or("");
    // (a) 1er ledger : control_ledger, à CHAQUE accès. `P10.21-g` : la perte est COMPTÉE, par trace.
    let maillon = control_ledger_append(st, if write { "superadmin.write" } else { "superadmin.read" }, superadmin, tenant, reason);
    if let Some(cause) = maillon.cause_de_non_inscription().filter(|c| *c != CAUSE_SANS_PLAN_DE_CONTROLE) {
        crate::metrics::compter_un_acces_operateur_non_trace(
            if write { TRACE_OPERATEUR_CONTROLE_ECRITURE } else { TRACE_OPERATEUR_CONTROLE_LECTURE },
            cause,
        );
    }
    // (b) 2e ledger : event NON-DÉSACTIVABLE dans la base du tenant (debounce en lecture, forcé en write).
    let evenement = poser_l_evenement_du_tenant(st, superadmin, tenant, write, reason);
    match (maillon, evenement) {
        (MaillonDeRegistre::Inscrit, _) | (_, EvenementDuTenant::Ecrit | EvenementDuTenant::CouvertParLaFenetre) => {
            TraceDAccesOperateur::AuMoinsUneTrace
        }
        (MaillonDeRegistre::NonInscrit(cause_du_maillon), EvenementDuTenant::Perdu(cause_de_l_evenement)) => {
            TraceDAccesOperateur::AucuneTrace { cause_du_maillon, cause_de_l_evenement }
        }
    }
}

/// `P10.21-p` — CE QU'UN ACCÈS OPÉRATEUR CROSS-TENANT LAISSE COMME PREUVE, connu AVANT que la requête ne
/// soit servie. Deux issues et pas quatre : la décision ne dépend que de « au moins une trace » ; laquelle
/// manque est déjà comptée par trace (`acces_operateur_non_traces`).
#[derive(Debug)]
pub(crate) enum TraceDAccesOperateur {
    /// Le maillon du journal de contrôle est inscrit, ou l'événement du tenant visité est écrit (ou couvert
    /// par celui déjà écrit dans la fenêtre de debounce) : l'accès peut passer.
    AuMoinsUneTrace,
    /// Ni l'un ni l'autre : servir cet accès le rendrait indétectable. Les causes du moteur sont portées
    /// pour la sortie d'erreur, jamais pour la réponse.
    AucuneTrace { cause_du_maillon: String, cause_de_l_evenement: String },
}

/// `P10.21-p` — LA PHRASE DU REFUS D'UN ACCÈS CROSS-TENANT QUI N'A PU ÊTRE TRACÉ NULLE PART. Écrite une
/// fois ; elle ne nomme ni le compte, ni le tenant, ni la cause du moteur.
pub(crate) const CAUSE_ACCES_OPERATEUR_SANS_TRACE: &str =
    "ACCÈS REFUSÉ : cet accès cross-tenant n'a pas pu être tracé — ni le journal du plan de contrôle ni la \
     base du tenant visité n'ont pris la trace qui l'atteste — et il est refusé pour cette raison : aucune \
     donnée n'a été lue ni écrite. Réessayez quand l'une des deux bases accepte de nouveau les écritures, \
     et signalez-le.";

impl TraceDAccesOperateur {
    /// Le refus à servir AVANT le gestionnaire quand aucune trace ne porte l'accès ; `None` sinon. 503 : la
    /// cause est une indisponibilité des journaux, pas un défaut de droit. La sortie d'erreur porte les deux
    /// causes du moteur, sans compte, tenant ni jeton.
    pub(crate) fn refus_si_aucune_trace(&self) -> Option<Response> {
        match self {
            Self::AuMoinsUneTrace => None,
            Self::AucuneTrace { cause_du_maillon, cause_de_l_evenement } => {
                eprintln!(
                    "[operator_access] REFUS : accès cross-tenant sans aucune trace (maillon de contrôle : {cause_du_maillon} ; événement du tenant : {cause_de_l_evenement})"
                );
                Some(err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_ACCES_OPERATEUR_SANS_TRACE))
            }
        }
    }
}

/// `P10.21-p` — CE QUE LE SECOND JOURNAL A FAIT POUR CET ACCÈS.
enum EvenementDuTenant {
    /// La ligne est écrite dans la base du tenant visité.
    Ecrit,
    /// Lecture débouncée : un événement de ce couple (opérateur, tenant) a été ÉCRIT dans la fenêtre — la
    /// fenêtre ne couvre qu'une fois CONFIRMÉE, après l'INSERT réussi (`P10.21-q`) ; une réservation en
    /// cours ne couvre rien — et c'est lui qui atteste les lectures de la fenêtre auprès du tenant.
    CouvertParLaFenetre,
    /// Rien n'est entré ; la cause est portée, la perte comptée et la réservation oubliée.
    Perdu(String),
}

/// (b) L'événement NON-DÉSACTIVABLE posé dans la base du tenant visité. Extrait d'`emit_operator_access`
/// pour que son issue se lise en un seul type.
fn poser_l_evenement_du_tenant(st: &AppState, superadmin: &str, tenant: &str, write: bool, reason: &str) -> EvenementDuTenant {
    let now_i = now();
    let jeton = match operator_access_should_emit(superadmin, tenant, now_i, write) {
        DecisionDeFenetre::Couverte => return EvenementDuTenant::CouvertParLaFenetre,
        DecisionDeFenetre::Reservee(jeton) => jeton,
    };
    let trace_du_tenant = if write { TRACE_OPERATEUR_TENANT_ECRITURE } else { TRACE_OPERATEUR_TENANT_LECTURE };
    // `P10.20-b` — quatre issues, une seule conduite (la trace du tenant est perdue, comptée, la réservation oubliée ;
    // rien n'est écrit dans une autre base) : seule la cause diffère. Une ligne du catalogue NON LUE et un tenant ACTIF
    // dont la base n'est pas ouverte ne sont plus comptés sous « base non résoluble » ; la seconde cause ne porte que le
    // mot fixe de sa classe, le détail est au journal du démon (`state::ready_lu`).
    let handle = match st.tenants.handle_ouverte_lu(tenant) {
        Ok(OuvertureDuTenant::Servie(handle)) => handle,
        Ok(OuvertureDuTenant::NonServable) => {
            return perdre_la_trace_du_tenant(superadmin, tenant, jeton, trace_du_tenant, "base du tenant non résoluble au moment de l'écriture")
        }
        Ok(OuvertureDuTenant::NonOuvert(cause)) => {
            let cause = format!("base du tenant NON ouverte au moment de l'écriture ({})", cause.classe.mot());
            return perdre_la_trace_du_tenant(superadmin, tenant, jeton, trace_du_tenant, &cause);
        }
        Err(e) => {
            let cause = format!("ligne du catalogue des tenants NON LUE au moment de l'écriture ({e})");
            return perdre_la_trace_du_tenant(superadmin, tenant, jeton, trace_du_tenant, &cause);
        }
    };
    let conn = handle.lock();
    let (sev, action, msg) = if write {
        (4, "write", format!("BREAK-GLASS : l'opérateur plateforme '{superadmin}' a ÉCRIT dans vos données (raison : {reason})"))
    } else {
        (2, "read", format!("l'opérateur plateforme '{superadmin}' a consulté vos données (lecture cross-tenant)"))
    };
    let fields = json!({ "operator": superadmin, "access": action, "reason": reason }).to_string();
    // `P10.21-g` — L'ÉCRITURE EST COMPTÉE : une ligne, ou la perte est comptée et la réservation OUBLIÉE.
    // `P10.21-q` — la fenêtre n'est CONFIRMÉE qu'ici, une fois la ligne entrée.
    match conn.execute(
        // origin='daemon' (v72/M4) : marqueur d'accès opérateur NON-purgeable et NON-forgeable (cf. retention_run).
        "INSERT INTO event(ts,source,category,severity,message,host,fields,origin) \
         VALUES(?1,'plume-operator-access','audit',?2,?3,'plume-daemon',?4,'daemon')",
        params![now_i, sev, msg, fields],
    ) {
        Ok(1) => {
            confirmer_la_fenetre(superadmin, tenant, jeton, now_i);
            EvenementDuTenant::Ecrit
        }
        Ok(n) => perdre_la_trace_du_tenant(superadmin, tenant, jeton, trace_du_tenant, &format!("{n} ligne(s) écrite(s) au lieu d'une")),
        Err(e) => perdre_la_trace_du_tenant(superadmin, tenant, jeton, trace_du_tenant, &e.to_string()),
    }
}

/// `P10.21-g` — LES QUATRE TRACES D'UN ACCÈS OPÉRATEUR CROSS-TENANT, vocabulaire FERMÉ du compteur
/// `acces_operateur_non_traces` : le maillon du journal de contrôle et l'événement posé dans la base du
/// tenant visité, en lecture et en écriture (break-glass). Aucun ne porte le compte ni le tenant.
pub(crate) const TRACE_OPERATEUR_CONTROLE_LECTURE: &str = "control_ledger.superadmin.read";
pub(crate) const TRACE_OPERATEUR_CONTROLE_ECRITURE: &str = "control_ledger.superadmin.write";
pub(crate) const TRACE_OPERATEUR_TENANT_LECTURE: &str = "tenant.plume-operator-access.read";
pub(crate) const TRACE_OPERATEUR_TENANT_ECRITURE: &str = "tenant.plume-operator-access.write";

/// `P10.21-g` — L'ÉVÉNEMENT D'ACCÈS N'EST PAS ENTRÉ DANS LA BASE DU TENANT : la perte est comptée, et
/// la réservation de cet accès est OUBLIÉE (`P10.21-q` : la sienne seulement, par son jeton — ni celle
/// d'un accès concurrent, ni une fenêtre qu'un autre a confirmée). Une réservation jamais confirmée ne
/// couvre aucune lecture ; l'oubli la retire de la table bornée.
fn perdre_la_trace_du_tenant(superadmin: &str, tenant: &str, jeton: u64, trace: &'static str, cause: &str) -> EvenementDuTenant {
    crate::metrics::compter_un_acces_operateur_non_trace(trace, cause);
    oublier_la_reservation(superadmin, tenant, jeton);
    EvenementDuTenant::Perdu(cause.to_string())
}

/// (#2c) Le tenant dont le RÔLE PER-TENANT compte pour l'autorisation d'une route de gestion : UNIQUEMENT
/// les routes `grants` (un tenant-admin gère les grants de SON tenant). Pour le CRUD de tenant (super-admin
/// only) ou la liste, renvoie None -> auth_guard prend le contexte `default` (toujours résoluble), afin que
/// le garde fail-closed ne bloque JAMAIS un super-admin opérateur (ni un DELETE d'un tenant suspendu).
pub(crate) fn mgmt_target_tenant(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/api/tenants/")?;
    let mut parts = rest.splitn(3, '/');
    let id = parts.next().unwrap_or("");
    let sub = parts.next();
    if sub == Some("grants") && !id.is_empty() {
        return Some(id.to_string());
    }
    None
}

/// (#2c) Rôle de l'actor SUR le tenant de gestion `grants` visé, pour l'AUTORISATION (path-guard + handler).
/// Résout le rôle PER-TENANT via les grants UNIQUEMENT (SSO map LIVE ou table `grant`) — comme
/// resolve_tenant_access. Un NON-MEMBRE (aucun grant sur ce tenant) NE doit PAS hériter du plancher
/// d'identité : un admin local/config non-superadmin (role_floor="admin", exclu du data-plane par
/// resolve_tenant_access) hériterait sinon d'un rôle admin sur un tenant tiers et gérerait ses grants
/// (escalade cross-tenant). Repli non-membre : "admin" pour un SUPER-ADMIN (accès cross-tenant légitime,
/// borné par le flag is_superadmin en aval ; conserve son rôle non-viewer pour passer rbac_gate en écriture),
/// "viewer" pour tout autre (le path-guard + rbac_gate refusent alors la gestion des grants).
///
/// `P10.20-b` — `Err` : les droits n'ont pas été lus. Le repli non-membre n'est PAS pris (« viewer » affirmerait une
/// absence de droit, « admin » un accès inter-tenants décidé sans lecture) : l'appelant sert `CAUSE_DROITS_DU_COMPTE_NON_LUS`
/// en 503.
pub(crate) fn mgmt_grants_role(st: &AppState, user: &str, target: &str, sso_map: Option<&HashMap<String, String>>, is_sa: bool) -> rusqlite::Result<String> {
    Ok(grant_role_for(st, user, target, sso_map)?
        .unwrap_or_else(|| if is_sa { "admin".to_string() } else { "viewer".to_string() }))
}

/// (#2c) PATH-GUARD des routes de gestion des tenants (appelé par auth_guard, MODE 1 uniquement). Double le
/// re-check des handlers (défense en profondeur). Autorisations :
///  - `/api/my-tenants`                     -> tout user authentifié (switcher) ;
///  - `/api/tenants/{id}/grants[...]`        -> SUPER-ADMIN (n'importe quel tenant) OU admin de CE tenant ;
///  - toute autre `/api/tenants[...]` (CRUD/suspend/list/create) -> SUPER-ADMIN uniquement.
pub(crate) fn tenant_mgmt_gate(path: &str, role: &str, tenant: &str, is_superadmin: bool) -> Result<(), (StatusCode, &'static str)> {
    if path == "/api/my-tenants" {
        return Ok(());
    }
    let is_tenants_route = path == "/api/tenants" || path.starts_with("/api/tenants/");
    if !is_tenants_route {
        return Ok(());
    }
    if let Some(tid) = mgmt_target_tenant(path) {
        // Grants : super-admin (cross-tenant) OU tenant-admin borné à SON tenant courant.
        // #64 : AUTORITÉ ADMIN EFFECTIVE (effective_base_role) — le path-guard DOIT être cohérent avec le
        // re-check aval `can_manage_grants` (= `au.is_admin() && au.tenant==tid`, lui-même effective_base_role).
        // Un rôle composable base=admin de CE tenant gère donc ses propres grants (au lieu d'un 403 fail-closed
        // incohérent). Aucun raisonnement cross-tenant : le confinement `tenant == tid` (tenant courant du
        // caller) est INCHANGÉ. Pas de deny soustractif ici : la gestion des grants n'a PAS d'entrée dans
        // `route_denied_perm` (miroir exact de can_manage_grants, qui n'en applique aucun) -> rester cohérent.
        // Mode-0 / rôle de base -> byte-identique à `role == "admin"`.
        if is_superadmin || (effective_base_role(role) == "admin" && tenant == tid) {
            return Ok(());
        }
        return Err((StatusCode::FORBIDDEN, "gestion des grants réservée au super-admin ou à l'admin du tenant"));
    }
    // CRUD/suspend/list/create : SUPER-ADMIN uniquement (enforce SERVEUR).
    if is_superadmin {
        return Ok(());
    }
    Err((StatusCode::FORBIDDEN, "gestion des tenants réservée au super-admin plateforme"))
}

/// (#2c) Un actor peut-il gérer les grants du tenant `tid` ? Super-admin -> tout tenant ; sinon UNIQUEMENT
/// l'admin de CE tenant (jamais un autre, jamais un editor/viewer). Anti cross-tenant + anti-escalade.
pub(crate) fn can_manage_grants(au: &AuthUser, tid: &str) -> bool {
    au.is_superadmin || (au.is_admin() && au.tenant == tid)
}

/// (#2c) Rôle de grant VALIDE (enum FERMÉ). `is_superadmin` n'est JAMAIS un rôle assignable ici -> aucune
/// escalade plateforme possible via l'API de grants.
pub(crate) fn valid_grant_role(role: &str) -> bool {
    // #59 : un rôle COMPOSABLE n'est assignable que s'il est DÉFINI dans le catalogue (default-deny : un nom
    // inconnu reste rejeté). `is_superadmin` n'est JAMAIS un rôle assignable (aucune escalade plateforme).
    matches!(role, "admin" | "editor" | "viewer") || custom_role_lookup(role).is_some()
}

/// (#2c) Nom d'utilisateur plateforme valide (même politique que /api/users) : alphanumérique + `. _ -`.
pub(crate) fn platform_user_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// (#2c) Identifiant TEXT aléatoire pour une nouvelle ligne control-plane (platform_user). 96 bits hex.
/// TIRE SA MATIÈRE DU MÊME PRODUCTEUR que la clé de tenant -> il en hérite le fail-closed : `None` sans
/// entropie de l'OS, et l'appelant n'écrit RIEN. Un identifiant de control-plane n'est pas un secret, mais
/// il était fabriqué par la fonction qui fabrique les clés : le repli horodaté retiré de celle-ci se
/// déversait ici sans que rien ne le dise.
pub(crate) fn gen_control_id(prefix: &str) -> Option<String> {
    Some(format!("{prefix}{}", &tenant_generate_key()?[..24]))
}

/// (#2c) Résout l'id d'un `platform_user` par nom, en le CRÉANT (SSO-only, hash NULL, is_superadmin=0) s'il
/// n'existe pas — un grant ne peut référencer qu'un platform_user existant (matérialisation du grant SSO,
/// cf. spec B.3). Ne modifie JAMAIS is_superadmin d'un compte existant.
pub(crate) fn ensure_platform_user(cp: &ControlPlane, name: &str) -> Option<String> {
    ensure_platform_user_conn(&cp.conn.lock(), name)
}

/// `P10.21-r` — `ensure_platform_user` sur une connexion DÉJÀ tenue : celle de la transaction d'un geste de droit
/// (`grant_set`), pour que la matérialisation du compte plateforme entre dans la même transaction que le droit — un
/// droit refusé par l'anti-verrouillage n'y laisse pas de compte créé pour lui. Corps déplacé tel quel.
pub(crate) fn ensure_platform_user_conn(conn: &Connection, name: &str) -> Option<String> {
    if let Ok(id) = conn.query_row("SELECT id FROM platform_user WHERE name=?1", params![name], |r| r.get::<_, String>(0)) {
        return Some(id);
    }
    let id = gen_control_id("pu_")?;
    conn.execute(
        "INSERT INTO platform_user(id,name,hash,is_superadmin,created) VALUES(?1,?2,NULL,0,?3)",
        params![id, name, now()],
    )
    .ok()?;
    Some(id)
}

// `P10.34-h` — UN JETON SCIM D'UN TENANT NE RATTACHE JAMAIS UN COMPTE D'UN AUTRE TENANT (décision de l'exploitant,
// 2026-10-26 ; l'oracle par `userName` qui en découle est ACCEPTÉ). `platform_user` est global et son `name` est
// `UNIQUE` sur toute la plateforme : `POST /Users` retrouvait par son nom le compte d'un autre tenant et lui posait
// le droit demandé, et `PATCH /Groups` (ajout, ensemble servi d'un `replace`) admettait toute identité connue de la
// plateforme. Le jugement est désormais celui du TENANT APPELANT :
//  * l'identité porte un droit dans ce tenant -> rattachable (membre déjà là, même si elle a aussi un droit ailleurs) ;
//  * sinon, elle a été CRÉÉE par le `POST /Users` de ce tenant (`scim_provenance`) -> rattachable, même si un droit
//    lui a été posé depuis dans un autre tenant (par `grant_set`, hors SCIM) : l'identité reste celle de ce tenant ;
//  * sinon, elle porte un droit dans un AUTRE tenant -> étrangère ;
//  * sinon, elle a été CRÉÉE par le `POST /Users` d'un autre tenant -> étrangère ; celles d'un tenant DÉTRUIT
//    gardent une provenance scellée sur `(tenant détruit)` (`tenants::tenant_destroy`, et `tenants::tenant_provision`
//    pour une provenance restée sous l'identifiant d'un tenant créé), qu'aucun tenant ne porte : étrangères à tous, au
//    tenant recréé sous le même identifiant compris. LIMITE NOMMÉE : leur nom reste pris, `POST /Users` de ce nom rend
//    `409` à tout tenant, au tenant recréé compris (décision voisine de l'exploitant) ;
//  * sinon -> étrangère : SANS DROIT NI PROVENANCE nulle part — née avant la provenance, ou par une autre voie que
//    SCIM (`grant_set`, création de tenant), ou rendue telle par la destruction du seul tenant où elle avait un droit,
//    compte déprovisionné partout compris. DÉCISION DE L'EXPLOITANT RENDUE LE 2026-11-03 : rien ne dit à qui elle
//    appartient, donc AUCUN jeton SCIM ne la rattache — `POST /Users` de son nom rend le `409` d'un nom pris hors du
//    tenant (sans son id, rien d'écrit), `PATCH /Groups` (ajout et ensemble servi d'un `replace`) le `noTarget` d'un id
//    inconnu, pour CHAQUE tenant, au tenant recréé sous l'identifiant d'un tenant détruit compris. Elle était
//    rattachable par tout tenant (rétrocompat) et `POST /Users` de son nom servait son id. LA SORTIE DE CETTE CLASSE :
//    un droit posé dans un tenant par un administrateur, HORS SCIM (`tenants::grant_set`, qui écrit `"grant"`), la rend
//    membre de ce tenant (rattachable par lui, première branche) et étrangère aux autres. Le SSO n'est pas un chemin
//    SCIM : aucun chemin d'en-têtes ni de session n'appelle ce jugement (seul `scim.rs` le lit).

/// `P10.34-h` — la table de provenance des identités SCIM, dans la base de CONTRÔLE (jamais une base tenant).
/// Idempotente (`CREATE TABLE IF NOT EXISTS`), appelée par `migrate_control` : aucun changement de version de schéma.
/// Une ligne par identité CRÉÉE par `POST /Users` : le tenant dont le jeton l'a créée. Un échec est DIT sur la
/// sortie d'erreur : la table absente, chaque lecture de la provenance échoue et le geste SCIM refuse (fail-closed).
pub(crate) fn migrate_control_provenance_scim(conn: &Connection) {
    if let Err(e) = conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS scim_provenance(\
           user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, created INTEGER);",
    ) {
        eprintln!("[rbac] WARN table de provenance SCIM non créée : les gestes SCIM qui la lisent refuseront : {e}");
    }
}

/// `P10.34-h` — ce qu'un tenant peut faire d'une identité CONNUE de la plateforme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RattachementScim {
    /// Membre du tenant (un droit ici), ou provisionnée par lui (`scim_provenance`).
    Rattachable,
    /// Ni droit ici ni provenance de ce tenant : un droit dans un autre tenant, la provenance d'un autre tenant (détruit
    /// compris), ou ni droit ni provenance nulle part (décision de l'exploitant du 2026-11-03).
    Etrangere,
}

/// `P10.34-h` — UNE SEULE LECTURE : l'identité visée (`filtre`, constante du code : `p.id=?1` ou `p.name=?1`) et,
/// pour elle, droit ici et tenant créateur. `Ok(None)` : aucune identité (inconnue de la plateforme) ; `Err` : lecture
/// ratée, jamais servie comme une absence ni comme un rattachement. Ne lit pas `"grant".role`. Rattachable SEULEMENT
/// par un droit ici ou la provenance de ce tenant ; tout le reste (droit ailleurs, provenance d'un autre tenant, ni droit
/// ni provenance nulle part) est étranger : le droit dans un autre tenant n'est plus lu, aucune issue n'en dépend.
fn lire_le_rattachement_scim(conn: &Connection, tenant: &str, filtre: &'static str, valeur: &str) -> rusqlite::Result<Option<(String, RattachementScim)>> {
    use rusqlite::OptionalExtension as _;
    let lu: Option<(String, i64, Option<String>)> = conn
        .query_row(
            &format!(
                "SELECT p.id, \
                   EXISTS(SELECT 1 FROM \"grant\" g WHERE g.user_id=p.id AND g.tenant_id=?2), \
                   (SELECT s.tenant_id FROM scim_provenance s WHERE s.user_id=p.id) \
                 FROM platform_user p WHERE {filtre}"
            ),
            params![valeur, tenant],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(lu.map(|(id, ici, createur)| {
        let rattachement = if ici != 0 || createur.as_deref() == Some(tenant) {
            RattachementScim::Rattachable
        } else {
            RattachementScim::Etrangere
        };
        (id, rattachement)
    }))
}

/// `P10.34-h` — le rattachement de l'identité `uid` au tenant `tenant`, sur une connexion DÉJÀ tenue (celle de la
/// transaction du `PATCH /Groups`). `Ok(None)` : `uid` n'est pas une identité de la plateforme.
pub(crate) fn rattachement_scim_conn(conn: &Connection, tenant: &str, uid: &str) -> rusqlite::Result<Option<RattachementScim>> {
    Ok(lire_le_rattachement_scim(conn, tenant, "p.id=?1", uid)?.map(|(_, r)| r))
}

/// `P10.34-h` — pourquoi `POST /Users` n'a pas d'identité à servir.
#[derive(Debug)]
pub(crate) enum IdentiteScimNonPosee {
    /// Le nom est pris par une identité que ce tenant ne peut pas rattacher : rien n'est créé ni modifié.
    Etrangere,
    /// La lecture du nom (ou de son rattachement) a échoué : ni présence ni absence affirmée, rien d'écrit.
    Illisible(rusqlite::Error),
    /// Pas d'entropie, ou la base n'a pas pris l'écriture de la provenance ou de l'identité (cause du moteur, pour
    /// la sortie d'erreur du démon seulement).
    NonCreee(String),
}

/// `P10.34-h` — l'identité que `POST /Users` du tenant `tenant` sert pour `name` : l'existante si elle est
/// rattachable, sinon une identité NEUVE dont la provenance est ce tenant. La provenance s'écrit AVANT l'identité :
/// refusée, rien n'est créé (une identité sans provenance ne serait rattachable par aucun tenant, celui-ci compris, et
/// son nom serait pris pour tous) ; un nom pris par une identité étrangère — sans droit ni provenance nulle part
/// comprise — rend `Etrangere`, jamais son id ; l'identité refusée après
/// elle, il reste une ligne de provenance sur un identifiant jamais servi (96 bits aléatoires), inerte.
/// Ne modifie JAMAIS `is_superadmin` ni un compte existant.
///
/// `P10.34-q` — SUR UNE CONNEXION DÉJÀ TENUE : celle sous laquelle `POST /Users` vient de relire le jeton de la demande
/// (`scim::scim_exiger_le_jeton_sur`), pour qu'aucune destruction ni recréation du tenant ne tombe entre cette relecture et
/// la pose de l'identité.
pub(crate) fn poser_l_identite_scim_conn(conn: &Connection, tenant: &str, name: &str) -> Result<String, IdentiteScimNonPosee> {
    match lire_le_rattachement_scim(conn, tenant, "p.name=?1", name).map_err(IdentiteScimNonPosee::Illisible)? {
        Some((id, RattachementScim::Rattachable)) => return Ok(id),
        Some((_, RattachementScim::Etrangere)) => return Err(IdentiteScimNonPosee::Etrangere),
        None => {}
    }
    let id = gen_control_id("pu_").ok_or_else(|| IdentiteScimNonPosee::NonCreee("aucune entropie de l'OS".to_string()))?;
    conn.execute("INSERT INTO scim_provenance(user_id,tenant_id,created) VALUES(?1,?2,?3)", params![id, tenant, now()])
        .map_err(|e| IdentiteScimNonPosee::NonCreee(e.to_string()))?;
    conn.execute(
        "INSERT INTO platform_user(id,name,hash,is_superadmin,created) VALUES(?1,?2,NULL,0,?3)",
        params![id, name, now()],
    )
    .map_err(|e| IdentiteScimNonPosee::NonCreee(e.to_string()))?;
    Ok(id)
}

/// (#64) Compte les grants à AUTORITÉ ADMIN EFFECTIVE d'un tenant sur une connexion DÉJÀ tenue : littéral
/// `admin` OU rôle composable base=admin. SQL ne connaît pas `effective_base_role` -> on ÉNUMÈRE les rôles de
/// grant et on filtre en Rust. Sépare le comptage du verrouillage pour un usage sous-lock (SCIM group PATCH
/// tient déjà `cp.conn` -> pas de re-lock/deadlock). Mode-0 / rôles de base -> identique à `COUNT(role='admin')`.
///
/// `P10.21-o` — UN COMPTE NON LU N'EST PAS ZÉRO. Une préparation ratée rendait `0`, une ligne illisible
/// était retirée du compte (`.flatten()`) : tous les appelants comparent à `<= 1`, donc l'échec FERMAIT —
/// mais en affirmant « dernier administrateur du tenant », un fait que personne n'avait lu (et une ligne
/// illisible, retirée, pouvait être celle d'un administrateur). Toute ligne compte ou le compte échoue :
/// l'appelant refuse en nommant la cause (`CAUSE_DERNIER_ADMINISTRATEUR_NON_ETABLI` et sa sœur SCIM).
pub(crate) fn effective_admin_grant_count_conn(conn: &Connection, tid: &str) -> rusqlite::Result<i64> {
    let mut stmt = conn.prepare("SELECT role FROM \"grant\" WHERE tenant_id=?1")?;
    let roles = stmt.query_map(params![tid], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(roles.iter().filter(|r| effective_base_role(r) == "admin").count() as i64)
}

/// `P10.21-r` — CE GESTE RETIRERAIT-IL AU TENANT SON DERNIER ADMINISTRATEUR EFFECTIF ? (anti-lockout #59, #64 : ne
/// pas retirer ni rétrograder le DERNIER admin d'un tenant, sauf super-admin qui peut toujours re-granter.)
///
/// LU SUR LA CONNEXION DU GESTE, DÉJÀ EN TRANSACTION (`transaction_validee::jouer_le_geste_garde`) : la réponse vaut
/// pour l'écriture qui suit, aucune autre ne s'intercale. La forme d'avant (`tenant_admin_grant_count`, qui prenait et
/// rendait son propre verrou, et `scim_would_orphan_last_admin`, qui en prenait deux) lisait sous un verrou et
/// écrivait sous un autre : MESURÉ le 2026-09-25 (témoins `mpra_`), deux retraits concurrents des deux derniers
/// administrateurs passaient tous les deux, par SCIM (`PUT active=false`, `DELETE`) comme par `grant_set` et
/// `grant_delete` — zéro administrateur.
///
/// `nouveau_role` : `None` pour un retrait de tous les droits du membre dans le tenant (déprovisionnement,
/// `grant_delete`) ; `Some(r)` pour un droit REMPLACÉ par `r` (`grant_set`, et l'ajout SCIM qui écrase le rôle d'un
/// membre — `POST /Users` avec des groupes, `PATCH /Groups` `add`/`replace`, que l'énoncé de la clé ne nommait pas et
/// qui rétrogradaient le dernier administrateur sans aucune garde). Vrai SEULEMENT si le membre porte aujourd'hui
/// l'autorité admin effective (littéral `admin` ou rôle composable de base admin), que le rôle qui la remplace ne la
/// porte pas, et qu'il est le seul. `Err` : non établi — l'appelant refuse (503), jamais « permis ».
pub(crate) fn le_geste_retirerait_le_dernier_administrateur(
    conn: &Connection,
    tenant: &str,
    user_id: &str,
    nouveau_role: Option<&str>,
) -> rusqlite::Result<bool> {
    use rusqlite::OptionalExtension as _;
    // Un rôle qui garde l'autorité admin ne retire rien : jugé AVANT toute lecture (un ajout au groupe `admin` ne lit
    // rien, comme avant).
    if nouveau_role.is_some_and(|r| effective_base_role(r) == "admin") {
        return Ok(false);
    }
    let actuel: Option<String> = conn
        .query_row("SELECT role FROM \"grant\" WHERE user_id=?1 AND tenant_id=?2", params![user_id, tenant], |r| r.get(0))
        .optional()?;
    if !actuel.is_some_and(|r| effective_base_role(&r) == "admin") {
        return Ok(false);
    }
    Ok(effective_admin_grant_count_conn(conn, tenant)? <= 1)
}

/// `P10.21-o` — L'ANTI-VERROUILLAGE QUI N'A PAS PU LIRE REFUSE, ET LE DIT. Retirer ou rétrograder un droit
/// d'administration demande deux lectures (le droit visé est-il administrateur ? combien en reste-t-il ?).
/// Lues comme « pas administrateur » (`unwrap_or(false)`, `is_ok()`), elles OUVRAIENT la garde sur une
/// lecture ratée suivie d'une écriture qui passe : le dernier administrateur partait. Une lecture ratée
/// REFUSE désormais le geste, en 503, avant toute écriture — ni « permis », ni « dernier administrateur ».
pub(crate) const CAUSE_DERNIER_ADMINISTRATEUR_NON_ETABLI: &str =
    "DERNIER ADMINISTRATEUR NON ÉTABLI : le plan de contrôle n'a pas pu lire les droits d'administration \
     de ce tenant — ce geste pourrait lui retirer son dernier administrateur, il est REFUSÉ plutôt que \
     deviné. Rien n'est modifié ni tracé ; réessayez une fois le plan de contrôle de nouveau lisible.";

/// `P10.21-o` — LE REFUS D'UN GESTE D'ADMINISTRATION DONT L'ANTI-VERROUILLAGE N'A PAS PU LIRE : 503, la
/// cause du geste d'abord, celle du moteur entre parenthèses (même forme que `refuser_le_geste_non_ecrit`).
pub(crate) fn refuser_le_geste_sans_anti_verrouillage_lu(cause_du_moteur: &str) -> Response {
    err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_DERNIER_ADMINISTRATEUR_NON_ETABLI} ({cause_du_moteur})"))
}

/// (#2c) AUDIT : écrit un event `source='plume-tenant-admin'` DANS la base du tenant visé (visible du client,
/// cf. tâche 6). Le tenant doit être résoluble (sinon `SansBaseServie` — ex. destruction déjà faite, tenant suspendu,
/// tenant actif dont la base n'est pas ouverte).
///
/// `P10.21-m` — L'ÉVÉNEMENT REND SON ISSUE. Il était « best-effort » sous `let _ =` : une base du tenant qui
/// refusait l'`INSERT` laissait la réponse et le journal de contrôle dire le geste, pendant que le tenant ne le
/// voyait jamais dans ses propres événements, sans un mot nulle part. L'appelant consomme l'issue et l'AVOUE à
/// côté du succès (`avouer_l_evenement_du_tenant_non_ecrit`) : le geste est fait, il n'est jamais annulé.
///
/// `P10.20-b` — une ligne du catalogue NON LUE n'est plus rendue comme une base non servie (`SansBaseServie`, dont la
/// phrase affirme que la base de ce tenant n'est pas servie) : elle rend `CatalogueNonLu`, avoué sous sa phrase à elle,
/// et la cause du moteur va au journal du démon seul.
pub(crate) fn audit_tenant_event(st: &AppState, tenant: &str, action: &str, sev: i64, msg: &str, detail: Value) -> EvenementDAuditDuTenant {
    let handle = match st.tenants.handle_ouverte_lu(tenant) {
        Ok(OuvertureDuTenant::Servie(handle)) => handle,
        Ok(OuvertureDuTenant::NonServable) => return EvenementDAuditDuTenant::SansBaseServie,
        // `P10.20-b` — tenant ACTIF dont la base n'est pas ouverte (clé non résolue, base non ouverte) : sa base n'est pas
        // servie à cet instant, ce que dit exactement la phrase de `SansBaseServie` ; rien n'est écrit dans une autre
        // base, et la classe avec son détail sont au journal du démon (`state::ready_lu`, une fois par panne).
        Ok(OuvertureDuTenant::NonOuvert(_)) => return EvenementDAuditDuTenant::SansBaseServie,
        Err(e) => {
            eprintln!(
                "[tenants] WARN événement d'audit '{action}' NON écrit : ligne du catalogue des tenants NON LUE pour '{tenant}' \
                 ({e}) -> aucune base servie à cet événement, ni la sienne ni celle d'un autre"
            );
            return EvenementDAuditDuTenant::CatalogueNonLu;
        }
    };
    audit_tenant_event_sur(&handle, action, sev, msg, detail)
}

/// `P10.21-g` — LA MÊME ÉCRITURE, SUR UNE POIGNÉE DÉJÀ RÉSOLUE. La suspension en a besoin : l'événement
/// doit suivre la bascule écrite (jamais la précéder, sinon le tenant lit « suspendu » sur une bascule
/// refusée), et après la bascule la base du tenant ne se résout plus. La poignée est donc prise AVANT,
/// l'événement écrit APRÈS.
pub(crate) fn audit_tenant_event_sur(handle: &Mutex<Connection>, action: &str, sev: i64, msg: &str, detail: Value) -> EvenementDAuditDuTenant {
    let mut fields = serde_json::Map::new();
    fields.insert("action".into(), json!(action));
    if let Value::Object(m) = detail {
        for (k, v) in m {
            fields.insert(k, v);
        }
    }
    let conn = handle.lock();
    // `P10.21-m` — L'ÉCRITURE EST COMPTÉE : une ligne, ou `Perdu` (la cause du moteur au journal du démon seul).
    let ecriture = conn.execute(
        // origin='daemon' (v72/M4) : marqueur d'action tenant-admin NON-purgeable et NON-forgeable (cf. retention_run).
        "INSERT INTO event(ts,source,category,severity,message,host,fields,origin) \
         VALUES(?1,'plume-tenant-admin','audit',?2,?3,'plume-daemon',?4,'daemon')",
        params![now(), sev, msg, Value::Object(fields).to_string()],
    );
    let cause = match ecriture {
        Ok(1) => return EvenementDAuditDuTenant::Ecrit,
        Ok(n) => format!("{n} ligne(s) écrite(s) au lieu d'une"),
        Err(e) => e.to_string(),
    };
    eprintln!("[tenants] WARN événement d'audit '{action}' NON écrit dans la base du tenant : {cause}");
    EvenementDAuditDuTenant::Perdu
}

/// `P10.21-m` — CE QUE L'ÉVÉNEMENT D'AUDIT POSÉ DANS LA BASE D'UN TENANT A FAIT.
#[must_use = "un événement de tenant PERDU ou SANS BASE SERVIE doit être avoué par l'appelant qui affirme le geste (`avouer_l_evenement_du_tenant_non_ecrit`)"]
#[derive(Debug)]
pub(crate) enum EvenementDAuditDuTenant {
    /// La ligne est écrite dans la base du tenant.
    Ecrit,
    /// La base du tenant n'est pas servie (tenant suspendu, détruit, clé non résoluble) : l'événement n'a pas de
    /// destinataire. Ce n'est pas une écriture refusée, et c'est avoué quand même (`P10.30-d`) : chaque geste de
    /// `tenants.rs` qui l'obtient (création, suspension, réactivation, pose et retrait d'un droit) pose à côté de son
    /// succès `CLE_EVENEMENT_DU_TENANT_NON_ECRIT` sous la phrase `tenants::CAUSE_EVENEMENT_DU_TENANT_SANS_BASE_SERVIE`
    /// (`avouer_l_evenement_du_tenant_non_ecrit`) — le tenant ne verra pas ce geste parmi ses événements, même servi
    /// de nouveau.
    SansBaseServie,
    /// `P10.20-b` — la ligne du tenant au catalogue n'a pas pu être relue pour lui servir sa base : l'événement n'est
    /// pas écrit, sans que rien n'établisse que la base n'est pas servie. Avoué sous la même clé, par sa phrase à elle
    /// (`tenants::CAUSE_EVENEMENT_DU_TENANT_CATALOGUE_NON_LU`) ; la cause du moteur est au journal du démon.
    CatalogueNonLu,
    /// La base du tenant n'a pas pris l'événement. La cause du moteur est écrite au journal du démon, jamais
    /// dans un corps de réponse.
    Perdu,
}

impl EvenementDAuditDuTenant {
    pub(crate) fn est_perdu(&self) -> bool {
        matches!(self, Self::Perdu)
    }
}

/// `P10.21-m` — LA CLÉ SOUS LAQUELLE UN SUCCÈS AVOUE QUE L'ÉVÉNEMENT DU TENANT N'EST PAS ÉCRIT. Absente sur le
/// chemin nominal : le corps y ressort byte-identique.
pub(crate) const CLE_EVENEMENT_DU_TENANT_NON_ECRIT: &str = "evenement_du_tenant_non_ecrit";

/// `P10.21-m` — CE QU'UN SUCCÈS DIT QUAND LA BASE DU TENANT N'A PAS PRIS L'ÉVÉNEMENT D'AUDIT DU GESTE. Le geste
/// est fait (refuser mentirait, il est écrit au plan de contrôle) ; la phrase dit ce qui manque, sans la cause
/// du moteur (au journal du démon).
pub(crate) const CAUSE_EVENEMENT_DU_TENANT_NON_ECRIT: &str =
    "ÉVÉNEMENT DU TENANT NON ÉCRIT : le geste d'administration a bien eu lieu, mais la base du tenant n'a pas \
     pris l'événement d'audit qui le lui montre — ce tenant ne verra pas ce changement parmi ses propres \
     événements. Refaire le geste ne le comble pas : signalez-le.";

/// `P10.21-m` — POSE L'AVEU D'UN ÉVÉNEMENT DE TENANT PERDU À CÔTÉ D'UN SUCCÈS. Rien sur le chemin nominal (`Ecrit`).
/// `P10.30-d` — une base NON SERVIE (`SansBaseServie`) est avouée sous la même clé, par sa phrase à elle
/// (`tenants::CAUSE_EVENEMENT_DU_TENANT_SANS_BASE_SERVIE` : ce n'est pas une écriture refusée). Les deux issues
/// s'excluent : une seule phrase est posée. `P10.20-b` — une ligne du catalogue non lue (`CatalogueNonLu`) aussi, sous
/// la même clé et par sa phrase à elle (`tenants::CAUSE_EVENEMENT_DU_TENANT_CATALOGUE_NON_LU`) : les trois issues
/// s'excluent de même. C'est ici, et non à chaque geste, pour que la création d'un tenant
/// l'avoue sans changer la forme de son corps `201`, que le harnais de la console relit.
pub(crate) fn avouer_l_evenement_du_tenant_non_ecrit(corps: &mut Value, evenement: &EvenementDAuditDuTenant) {
    if evenement.est_perdu() {
        corps[CLE_EVENEMENT_DU_TENANT_NON_ECRIT] = json!(CAUSE_EVENEMENT_DU_TENANT_NON_ECRIT);
    } else if matches!(evenement, EvenementDAuditDuTenant::SansBaseServie) {
        corps[CLE_EVENEMENT_DU_TENANT_NON_ECRIT] = json!(crate::tenants::CAUSE_EVENEMENT_DU_TENANT_SANS_BASE_SERVIE);
    } else if matches!(evenement, EvenementDAuditDuTenant::CatalogueNonLu) {
        corps[CLE_EVENEMENT_DU_TENANT_NON_ECRIT] = json!(crate::tenants::CAUSE_EVENEMENT_DU_TENANT_CATALOGUE_NON_LU);
    }
}

/// (#2c) db_path d'un NOUVEAU tenant : `<répertoire de PLUME_DB>/tenants/<slug>/plume.db`. Un slug déjà
/// validé (tenant_slug_ok) est sûr en composant de chemin (alnum + `_`/`-`, jamais `/`/`.`).
pub(crate) fn tenant_db_path(st: &AppState, slug: &str) -> String {
    let base = std::path::Path::new(st.db_path.as_str())
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    base.join("tenants").join(slug).join("plume.db").to_string_lossy().into_owned()
}
