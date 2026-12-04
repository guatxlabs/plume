//! #50 — OUTPUTS / DESTINATIONS (forward des events normalisés vers un SINK EXTERNE).
//!
//! Plume ne faisait qu'INGÉRER ; ici il peut aussi SORTIR la donnée normalisée/filtrée vers une cible
//! externe -> il devient une couche de COLLECTE + NORMALISATION devant un autre SIEM (ou un archiveur
//! froid). Complète #40 (qui ROUTE en INTERNE par env_id) : #40 range, #50 exfiltre (explicitement,
//! admin-décidé). Miroir du modèle de confiance/secret du `notifier` webhook (l'admin décide OÙ part sa
//! donnée) et de la discipline curseur/watermark/last_error du connecteur (#3a, mais en SORTIE).
//!
//! SURFACE DE DATA-EXFIL — GARDE-FOUS (toutes appliquées ici) :
//!   - ADMIN-ONLY : CRUD gardé serveur (`au.is_admin()`) + route_min_role Admin (GET compris) — c'est de
//!     la donnée SOC qui QUITTE le périmètre.
//!   - SEND-ONLY / anti-SSRF : on POSTe/écrit vers un endpoint ADMIN-configuré (même trust que le notifier
//!     webhook) et on NE RENVOIE JAMAIS la réponse du sink à l'appelant (statut/motif seul en last_error,
//!     jamais le corps — invariant du client HTTP). Endpoint validé par la MÊME garde SSRF que les notifiers
//!     (`ssrf_guard`/`ssrf_check_host`) — À LA CRÉATION *et* AU POINT D'ÉGRESS : loopback/link-local=metadata/
//!     unspecified/IPv4-mapped-v6 REFUSÉS (RFC1918 selon `P7.20-a`, `prive_bloque_pour`), avec re-check DNS. Une destination interne ne
//!     peut ni être créée ni jamais égresser.
//!   - GOUVERNANCE : create/enable/delete d'une destination est LEDGERISÉ (audit_config_change,
//!     fail-closed transactionnel, source non-purgeable `plume-config`) — ET LE FLUSH MANUEL AVEC EUX
//!     (`config.destination.flush`, `P11.13-c`) : CONFIGURER la vanne se trace, l'OUVRIR aussi. Sans cette
//!     dernière, le seul geste par lequel la donnée sort VRAIMENT était le seul à ne rien inscrire, et
//!     cette phrase-ci, vraie, laissait croire le module couvert. La donnée qui sort = un événement
//!     d'audit tamper-evident, MÊME quand c'est un admin qui l'exporte.
//!   - SECRET : l'auth du sink (hec_token / auth_header webhook) vit dans le blob `config`, JAMAIS projeté
//!     (has_auth booléen seul, comme notifier.config) et NIÉ en lecture SQL brute par l'authorizer
//!     read-pool (#44/#45, `destination.config`).
//!   - FEED MACHINE (honnêteté) : une destination reçoit des events NORMALISÉS BRUTS (non masqués). Le
//!     masquage field-filter (#45) est un contrôle de LECTURE HUMAINE ; la destination est une infra
//!     explicitement configurée par l'admin -> c'est POURQUOI elle est admin-only + ledgerisée.
//!
//! WATERMARK / AT-LEAST-ONCE : `destination.watermark` = plus grand `event.id` DÉJÀ forwardé (curseur
//! monotone). Le forwarder lit un LOT BORNÉ d'events `id > watermark` matchant le filtre (ORDER BY id ASC
//! LIMIT batch_max), les envoie HORS lock writer, et n'avance le watermark QUE sur envoi RÉUSSI. Un sink
//! mort -> watermark gelé, last_error/error_count posés, re-tente au tick suivant (at-least-once, jamais de
//! trou) SANS jamais bloquer l'ingest (thread séparé ; l'ingest écrit `event` en append-only, ne touche
//! JAMAIS cette table). Sur succès, `id > watermark` exclut le lot -> jamais de ré-envoi infini.
//!
//! MODE 0 (byte-identique) : aucune destination -> `run_due_destinations` sélectionne 0 ligne -> no-op
//! strict (aucun réseau, aucune écriture, zéro coût sur l'ingest).
use crate::*;
use crate::handlers::transaction_validee::{ouvrir_la_transaction_du_geste, rendre_apres_validation, tracer_apres_coup};
use rusqlite::OptionalExtension;

// ===================================================================================================
// TYPES DE SINK. syslog | hec | webhook = FAITS. s3 | kafka = DESIGN/STUB (posent last_error explicite,
// n'avancent JAMAIS le watermark, ne crashent jamais).
// ===================================================================================================
pub(crate) fn dest_type_ok(t: &str) -> bool {
    matches!(t, "syslog" | "hec" | "webhook" | "s3" | "kafka")
}
/// Un type EFFECTIVEMENT implémenté (envoie réellement). Les stubs (s3/kafka) répondent explicitement.
pub(crate) fn dest_type_implemented(t: &str) -> bool {
    matches!(t, "syslog" | "hec" | "webhook")
}

/// Longueur max d'une valeur de filtre (borne, anti-abus).
pub(crate) const DEST_TOKEN_MAX: usize = 128;
/// Plafond DUR d'un lot forwardé par tick (borne la RAM + le débit réseau ; backpressure).
pub(crate) const DEST_BATCH_HARD_MAX: i64 = 5000;

/// Valeur de filtre allowlistée (category/source) : non vide, bornée, charset CIM (alnum + `._-:*`).
/// Jamais interpolée en SQL sans binding — c'est une garde de SURFACE, la sécurité vient des bound params.
fn dest_token_ok(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= DEST_TOKEN_MAX
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '*'))
}

// ===================================================================================================
// FILTRE ALLOWLISTÉ (quels events sortent). Réutilise la forme prédicat des politiques d'alerte #48 /
// du processeur #40 : un SÉLECTEUR STRUCTURÉ (jamais du SQL libre). Champs OPTIONNELS, TOUS bornés :
//   category    (eq, CIM)          env_id (eq, #49 env_id_ok)
//   source      (eq)               min_severity (>=, 0..=4)
// Compilé en clause WHERE à BOUND PARAMS -> injection-safe par construction.
// ===================================================================================================
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct DestFilter {
    pub category: Option<String>,
    pub source: Option<String>,
    pub env_id: Option<String>,
    pub min_severity: Option<i64>,
}

impl DestFilter {
    /// Parse un blob JSON de filtre (les clés absentes/vides -> None = pas de contrainte).
    pub(crate) fn from_json(v: &Value) -> DestFilter {
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        DestFilter {
            category: s("category"),
            source: s("source"),
            env_id: s("env_id"),
            min_severity: v.get("min_severity").and_then(|x| x.as_i64()).filter(|n| *n != 0),
        }
    }
    /// Valide chaque champ AVANT persistance (fail-closed : un filtre invalide est REFUSÉ à la création,
    /// jamais silencieusement ignoré). env_id via la MÊME allowlist que #49/#40 (env_id_ok).
    pub(crate) fn validate(&self) -> Result<(), String> {
        if let Some(c) = &self.category {
            if !dest_token_ok(c) { return Err("filter.category invalide (alnum + ._-:*)".into()); }
        }
        if let Some(s) = &self.source {
            if !dest_token_ok(s) { return Err("filter.source invalide (alnum + ._-:*)".into()); }
        }
        if let Some(e) = &self.env_id {
            if !env_id_ok(e) { return Err("filter.env_id invalide (alnum + ._- borné 64)".into()); }
        }
        if let Some(n) = self.min_severity {
            if !(0..=4).contains(&n) { return Err("filter.min_severity hors bornes (0..=4)".into()); }
        }
        Ok(())
    }
    /// Compile la clause WHERE ADDITIONNELLE (bound params) : ` AND category=?N AND ...`. Le premier param
    /// (?1) est TOUJOURS le watermark (curseur `id > ?1`) — construit par l'appelant ; ce compilateur
    /// démarre à ?2. Renvoie (clause, params) où params s'aligne EXACTEMENT sur les placeholders ajoutés.
    pub(crate) fn sql_where(&self, start_idx: usize) -> (String, Vec<rusqlite::types::Value>) {
        use rusqlite::types::Value as SV;
        let mut clause = String::new();
        let mut params: Vec<SV> = Vec::new();
        let mut idx = start_idx;
        if let Some(c) = &self.category {
            clause.push_str(&format!(" AND category = ?{idx}"));
            params.push(SV::Text(c.clone()));
            idx += 1;
        }
        if let Some(s) = &self.source {
            clause.push_str(&format!(" AND source = ?{idx}"));
            params.push(SV::Text(s.clone()));
            idx += 1;
        }
        if let Some(e) = &self.env_id {
            clause.push_str(&format!(" AND env_id = ?{idx}"));
            params.push(SV::Text(e.clone()));
            idx += 1;
        }
        if let Some(n) = self.min_severity {
            clause.push_str(&format!(" AND severity >= ?{idx}"));
            params.push(SV::Integer(n));
        }
        (clause, params)
    }
}

// ===================================================================================================
// VALIDATION D'ENDPOINT (send-only, anti-SSRF). webhook/hec -> http(s):// ; syslog -> tcp://. SEC-FIX #50 :
// la donnée SOC COMPLÈTE (non masquée) sort en continu vers cet endpoint admin-configuré -> on applique la
// MÊME garde SSRF que les notifiers (`ssrf_guard`/`ssrf_check_host` : loopback/link-local=metadata/unspecified/
// mapped-v6 REFUSÉS ; RFC1918 selon `prive_bloque_pour` ; re-check DNS). Rejet À LA CRÉATION -> jamais d'égress vers une cible interne.
// ===================================================================================================
/// Endpoint valide pour ce type de sink ? Schéma correct ET garde SSRF (cible interne refusée à la création).
/// `P7.20-a` : un endpoint SAISI PAR L'API (création, modification) est jugé de l'API, même s'il est celui d'une cible
/// déclarée — une adresse privée y est refusée par défaut.
pub(crate) fn dest_endpoint_ok(dtype: &str, endpoint: &str) -> bool {
    dest_endpoint_ok_selon(dtype, endpoint, OrigineDeLaCible::Api)
}
/// `P7.20-a` — le refus d'un endpoint saisi par l'API, quand il tient à sa SEULE adresse privée : il nomme les
/// réglages qui le lèvent (`LEVIERS_DU_REFUS_D_ADRESSE_PRIVEE`).
pub(crate) const PHRASE_ADRESSE_PRIVEE_D_UNE_DESTINATION: &str = "endpoint refusé : adresse privée (10/8, 172.16/12, \
192.168/16) pour une destination saisie par l'API — PLUME_SSRF_ALLOW (hôte ou CIDR) l'admet, PLUME_SSRF_BLOCK_PRIVATE=0 admet \
toute adresse privée ; une destination écrite en surcouche config.d est admise";
/// Le refus de cet endpoint saisi par l'API tient-il à sa seule adresse privée ?
fn endpoint_refuse_pour_sa_seule_adresse_privee(dtype: &str, endpoint: &str) -> bool {
    let e = endpoint.trim();
    match dtype {
        "webhook" | "hec" => refusee_pour_sa_seule_adresse_privee(e, OrigineDeLaCible::Api),
        "syslog" => match hote_et_port_syslog(e) {
            Some((h, port)) => hote_refuse_pour_sa_seule_adresse_privee(&h, port, OrigineDeLaCible::Api),
            None => false,
        },
        _ => false,
    }
}
/// Le refus servi pour un endpoint saisi par l'API : la phrase d'avant, ou celle de l'adresse privée.
fn refus_d_un_endpoint(phrase_d_avant: &'static str, dtype: &str, endpoint: &str) -> Response {
    if endpoint_refuse_pour_sa_seule_adresse_privee(dtype, endpoint) {
        bad_req(PHRASE_ADRESSE_PRIVEE_D_UNE_DESTINATION)
    } else {
        bad_req(phrase_d_avant)
    }
}
/// Le même jugement pour une origine décidée par l'appelant (une surcouche `config.d` est de configuration).
pub(crate) fn dest_endpoint_ok_selon(dtype: &str, endpoint: &str, origine: OrigineDeLaCible) -> bool {
    let e = endpoint.trim();
    match dtype {
        "webhook" | "hec" => {
            let low = e.to_ascii_lowercase();
            if !(low.starts_with("http://") || low.starts_with("https://")) {
                return false;
            }
            // garde SSRF complète (host + résolution DNS) — même choke-point que egress_url_ok des notifiers.
            ssrf_guard_selon_l_origine(e, origine).is_ok()
        }
        "syslog" => {
            let rest = match e.to_ascii_lowercase().strip_prefix("tcp://") {
                Some(_) => e.splitn(2, "://").nth(1).unwrap_or(""),
                None => return false,
            };
            let hostport = rest.split('/').next().unwrap_or("");
            match hostport.rsplit_once(':') {
                Some((h, p)) => match p.parse::<u16>() {
                    Ok(port) => !h.is_empty() && ssrf_check_host(h, port, origine).is_ok(),
                    Err(_) => false,
                },
                None => false,
            }
        }
        // stubs : endpoint libre (jamais contacté) ; on exige juste non-vide pour l'UI.
        "s3" | "kafka" => !e.is_empty(),
        _ => false,
    }
}

// ===================================================================================================
// SÉRIALISATION D'UN EVENT (feed machine). Round-trip canonique : `fields` (blob JSON en base) reparsé
// en Value si valide, sinon conservé en chaîne. AUCUN masquage (feed machine, cf. en-tête du module).
// ===================================================================================================
#[derive(Debug, Clone)]
pub(crate) struct FwdEvent {
    pub id: i64,
    pub json: Value,
    pub ts: i64,
    pub host: String,
    pub source: String,
    pub category: String,
    pub severity: i64,
}

pub(crate) fn row_to_fwd(
    id: i64, ts: i64, source: String, category: String, severity: i64, message: String,
    host: Option<String>, src_ip: Option<String>, dst_ip: Option<String>, url: Option<String>,
    fields: Option<String>, env_id: String,
) -> FwdEvent {
    let fields_v: Value = fields.as_deref()
        .and_then(|f| serde_json::from_str::<Value>(f).ok())
        .unwrap_or_else(|| fields.clone().map(Value::String).unwrap_or(Value::Null));
    // `json!` MEUT ses feuilles -> on clone les champs RÉUTILISÉS ensuite dans FwdEvent (source/category/host).
    let source_s = source.clone();
    let category_s = category.clone();
    let host_s = host.clone().unwrap_or_default();
    let json = json!({
        "id": id, "ts": ts, "source": source, "category": category, "severity": severity,
        "message": message, "host": host, "src_ip": src_ip, "dst_ip": dst_ip, "url": url,
        "fields": fields_v, "env_id": env_id,
    });
    FwdEvent {
        id, json, ts,
        host: host_s,
        source: source_s, category: category_s, severity,
    }
}

// ===================================================================================================
// WIRE : forme réseau prête à émettre (construite HORS lock, testable sans socket). Le transport réel
// (`dest_transport_pour_l_objet`) OU un mock (tests) la consomme. Http renvoie un statut (2xx=ok) ; Tcp renvoie 0=ok.
// ===================================================================================================
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Wire {
    Http { method: String, url: String, headers: Vec<(String, String)>, body: Vec<u8> },
    Tcp { host: String, port: u16, body: Vec<u8> },
}

/// Sévérité Plume (0..4) -> sévérité syslog (0..7, RFC5424). Plus le chiffre est BAS, plus c'est grave.
fn syslog_severity(plume_sev: i64) -> i64 {
    match plume_sev { 4 => 2, 3 => 3, 2 => 4, 1 => 5, _ => 6 }
}
/// Neutralise CR/LF (framing syslog par ligne) — anti injection de message.
fn oneline_out(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

/// Construit une ligne RFC5424 : `<PRI>1 TS HOST plume - - - {json}`. PRI = facility(1=user)*8 + sev.
fn rfc5424_line(ev: &FwdEvent) -> String {
    let pri = 8 + syslog_severity(ev.severity);
    let ts = epoch_to_iso8601(ev.ts);
    let host = if ev.host.is_empty() { "-".to_string() } else { oneline_out(&ev.host) };
    // MSG = JSON compact de l'event (structured payload machine), neutralisé CR/LF pour le framing.
    let msg = oneline_out(&ev.json.to_string());
    format!("<{pri}>1 {ts} {host} plume - - - {msg}")
}

/// `P7.20-a` — L'URL D'ÉMISSION d'une destination, telle que `build_wire` la présente à la garde : l'`endpoint` d'un
/// webhook, `<endpoint>/services/collector/event` d'un HEC, `tcp://hôte:port` d'un syslog. None : type sans émission ou
/// endpoint illisible. Inscrite pour une surcouche, jugée par l'inventaire du démarrage (daemon/src/overlays_oac.rs).
pub(crate) fn cible_d_emission(dtype: &str, endpoint: &str) -> Option<String> {
    match dtype {
        "webhook" => Some(endpoint.to_string()),
        "hec" => Some(url_hec_d_emission(endpoint)),
        "syslog" => hote_et_port_syslog(endpoint).map(|(h, p)| forme_tcp_d_un_syslog(&h, p)),
        _ => None,
    }
}
/// URL de collecte d'un HEC : `<endpoint>/services/collector/event`.
fn url_hec_d_emission(endpoint: &str) -> String {
    format!("{}/services/collector/event", endpoint.trim_end_matches('/'))
}
/// (hôte, port) d'un endpoint syslog `tcp://hôte:port[/…]` — la lecture de `build_wire`.
pub(crate) fn hote_et_port_syslog(endpoint: &str) -> Option<(String, u16)> {
    let rest = endpoint.trim().splitn(2, "://").nth(1).unwrap_or("");
    let hostport = rest.split('/').next().unwrap_or("");
    hostport.rsplit_once(':').and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h.to_string(), p)))
}
/// La forme sous laquelle un envoi syslog est jugé par la garde (`dest_transport_pour_l_objet`) et inscrit
/// (`cible_d_emission`).
fn forme_tcp_d_un_syslog(host: &str, port: u16) -> String {
    format!("tcp://{host}:{port}")
}
/// `P7.20-a` — la garde d'un envoi syslog : l'origine est celle de la forme `tcp://hôte:port` au regard des seules
/// cibles inscrites pour CETTE destination (une destination syslog écrite en surcouche y est de configuration).
pub(crate) fn garde_d_un_envoi_syslog(host: &str, port: u16, cibles: &[crate::ledger::CibleDeConfiguration]) -> Result<(), String> {
    ssrf_check_host(host, port, crate::ledger::origine_de_l_url(&forme_tcp_d_un_syslog(host, port), cibles))
}
/// Les cibles de configuration de la destination `id` dans la base de `conn`, pour la ligne qui émet (`dtype`,
/// `endpoint` tels que lus pour l'envoi) : celles inscrites pour elle, si elle les porte encore.
pub(crate) fn cibles_inscrites_de_la_destination(conn: &Connection, id: i64, dtype: &str, endpoint: &str) -> Vec<crate::ledger::CibleDeConfiguration> {
    crate::overlays_oac::cibles_de_configuration_d_une_destination(&crate::ledger::base_de(conn), id, dtype, endpoint)
}

/// Construit la forme WIRE pour un lot d'events selon le type de sink. PURE (aucun socket) -> testable.
/// Lit le SECRET d'auth dans `config` (hec_token / auth_header). Erreur = config/endpoint invalide (jamais
/// le secret dans le message).
pub(crate) fn build_wire(dtype: &str, endpoint: &str, config: &Value, events: &[FwdEvent]) -> Result<Wire, String> {
    match dtype {
        // WEBHOOK : POST d'un tableau JSON d'events (feed machine). Auth optionnelle `config.auth_header`
        // (secret, ex `Authorization: Bearer x`), neutralisée CR/LF (anti-injection d'en-tête).
        "webhook" => {
            let arr: Vec<&Value> = events.iter().map(|e| &e.json).collect();
            let body = json!({ "events": arr }).to_string().into_bytes();
            let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            let auth = config.get("auth_header").and_then(|x| x.as_str()).unwrap_or("").trim();
            if !auth.is_empty() {
                let (k, v) = match auth.split_once(':') {
                    Some((k, v)) => (oneline_out(k.trim()), oneline_out(v.trim())),
                    None => ("Authorization".to_string(), oneline_out(auth)),
                };
                headers.push((k, v));
            }
            Ok(Wire::Http { method: "POST".into(), url: endpoint.to_string(), headers, body })
        }
        // HEC-OUT : wire-compatible Splunk HTTP Event Collector. POST NDJSON d'enveloppes {time,host,
        // source,sourcetype,event} vers <endpoint>/services/collector/event, auth `Authorization: Splunk <tok>`.
        "hec" => {
            let token = config.get("hec_token").and_then(|x| x.as_str()).unwrap_or("").trim();
            if token.is_empty() {
                return Err("config.hec_token requis (HEC-out)".into());
            }
            let mut body = String::new();
            for e in events {
                let env = json!({
                    "time": e.ts, "host": e.host, "source": e.source,
                    "sourcetype": e.category, "event": e.json,
                });
                body.push_str(&env.to_string());
                body.push('\n');
            }
            let url = url_hec_d_emission(endpoint);
            let headers = vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Authorization".to_string(), format!("Splunk {}", oneline_out(token))),
            ];
            Ok(Wire::Http { method: "POST".into(), url, headers, body: body.into_bytes() })
        }
        // SYSLOG : RFC5424 sur TCP nu, 1 ligne \n par event (framing par ligne). Endpoint tcp://host:port.
        "syslog" => {
            let (host, port) = hote_et_port_syslog(endpoint)
                .ok_or_else(|| "endpoint syslog invalide (tcp://host:port)".to_string())?;
            let mut body = String::new();
            for e in events {
                body.push_str(&rfc5424_line(e));
                body.push('\n');
            }
            Ok(Wire::Tcp { host, port, body: body.into_bytes() })
        }
        other => Err(format!("type de sink non émissible: {other}")),
    }
}

/// TRANSPORT RÉEL (send-only) d'une destination dont les cibles inscrites sont `cibles` (`P7.20-a` : seules les siennes,
/// `cibles_inscrites_de_la_destination`). Http via le client minimal (jamais le corps de réponse en erreur) ; Tcp via
/// socket nu borné 10 s. À appeler HORS lock writer (le réseau ne bloque JAMAIS l'ingest).
pub(crate) fn dest_transport_pour_l_objet(w: &Wire, cibles: &[crate::ledger::CibleDeConfiguration]) -> Result<u16, String> {
    match w {
        Wire::Http { method, url, headers, body } => {
            // SEC-FIX #50 : garde SSRF AU POINT D'ÉGRESS (choke-point non contournable, y compris si la ligne
            // a été insérée hors du chemin create/update). Cible interne -> Err (last_error, watermark gelé).
            crate::ledger::ssrf_guard_pour_l_objet(url, cibles)?;
            let hdr: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            // http_call ne met JAMAIS le corps dans une erreur (invariant #3a) -> statut/motif seul remonte.
            let resp = crate::ledger::appel_reseau_apres_la_garde(method, url, &hdr, Some(body))?;
            Ok(resp.status)
        }
        Wire::Tcp { host, port, body } => {
            use std::io::Write;
            // SEC-FIX #50 : même garde SSRF pour le syslog tcp:// (never-egress interne refusé au point d'envoi).
            garde_d_un_envoi_syslog(host, *port, cibles)?;
            // Sous `cfg(test)`, un témoin du fil courant peut intercepter l'envoi déjà jugé (aucun réseau).
            #[cfg(test)]
            {
                if let Some(reponse) = crate::ledger::temoin_de_l_egress::intercepter("TCP", &forme_tcp_d_un_syslog(host, *port)) {
                    return reponse.map(|_| 0);
                }
            }
            let mut sock = std::net::TcpStream::connect((host.as_str(), *port))
                .map_err(|e| format!("connexion syslog {host}:{port} : {e}"))?;
            let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
            sock.write_all(body).map_err(|e| format!("écriture syslog : {e}"))?;
            Ok(0) // succès TCP (pas de statut applicatif)
        }
    }
}

/// Un envoi est-il un SUCCÈS ? Tcp -> 0 ; Http -> 2xx. Tout autre statut = échec (watermark non avancé).
fn transport_ok(status: u16) -> bool {
    status == 0 || (200..300).contains(&status)
}

/// `last_error` d'une destination dont le lot est parti mais dont le filigrane est refusé (`P10.33-h`) : constante
/// nommée, sans l'endpoint (il peut porter une crédence) ni un événement.
pub(crate) const FILIGRANE_NON_ECRIT_APRES_ENVOI: &str =
    "lot transmis au puits, filigrane non écrit : le même lot repartira à la prochaine échéance";

// ===================================================================================================
// FORWARDER (cœur). Miroir SORTIE de poll_one_connector : lit un lot borné, envoie HORS lock, avance le
// watermark UNIQUEMENT sur succès. FAIL-SAFE : ne remonte jamais (toute erreur -> last_error).
// ===================================================================================================
/// Forwarde UN lot pour la destination `id`. `transport` injectable (mock en test, `dest_transport_pour_l_objet` en
/// prod). `now_ts` figé par l'appelant. Ne panique jamais (l'appelant l'enrobe en catch_unwind malgré tout).
///
/// REND SON BILAN (`P4.1-r`) : `Illisible` si le lot d'événements n'a pas pu être lu — la destination n'a
/// rien transmis ce tick, son `last_error` le dit désormais aussi ; `Lue(n)` sinon, où `n` compte un
/// événement du lot que la base n'a pas su décoder. Un tel événement ne part PAS et le lot est refusé
/// (filigrane gelé, `last_error` nomme l'identifiant) : avant, `.flatten()` le sautait et le filigrane
/// passait dessus — un événement JAMAIS transmis au SOC, sans aucune trace. `P10.20-w` : `Lue(1)` compte AUSSI
/// un lot transmis au puits dont le filigrane n'a pas été écrit (refus ou zéro ligne) — ce lot repartira.
pub(crate) fn forward_one_destination<T>(
    db: &Arc<Mutex<Connection>>, id: i64, dtype: &str, endpoint: &str,
    config_json: &str, filter_json: &str, batch_max: i64, watermark: i64, now_ts: i64, transport: T,
) -> crate::bilan_de_tick::BilanDeTick
where
    T: Fn(&Wire) -> Result<u16, String>,
{
    use crate::mesure_environnement::Mesure;
    // STUBS s3/kafka : jamais de réseau, watermark JAMAIS avancé, last_error explicite (non-silence).
    if !dest_type_implemented(dtype) {
        let conn = db.lock();
        let _ = conn.execute(
            "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
            params![now_ts, format!("type '{dtype}' = design/stub (non implémenté ; aucun forward)"), id],
        );
        return Mesure::Lue(0);
    }
    let filt = DestFilter::from_json(&serde_json::from_str::<Value>(filter_json).unwrap_or_else(|_| json!({})));
    let batch = batch_max.clamp(1, DEST_BATCH_HARD_MAX);

    // 1) LOT BORNÉ d'events NEUFS matchant le filtre (curseur id > watermark). Bound params : ?1=watermark,
    //    puis le filtre. Lecture SOUS lock writer, BORNÉE (LIMIT) -> brève ; RELÂCHÉE avant le réseau.
    let (clause, fparams) = filt.sql_where(2);
    let sql = format!(
        "SELECT id,ts,source,category,severity,message,host,src_ip,dst_ip,url,fields,env_id \
         FROM event WHERE id > ?1{clause} ORDER BY id ASC LIMIT {batch}"
    );
    let events: Vec<FwdEvent> = {
        let conn = db.lock();
        let mut all: Vec<rusqlite::types::Value> = vec![rusqlite::types::Value::Integer(watermark)];
        all.extend(fparams);
        // Le lot qu'on ne sait pas LIRE : la destination ne transmet rien ce tick, et elle le DIT
        // (`last_error`, `error_count`) au lieu de rendre la main comme si rien n'était dû.
        // `P10.31-j` — le bilan PUBLIÉ (servi à tout lecteur, de tout tenant) ne nomme ni la destination ni le texte du
        // moteur ; les deux partent au journal du démon. `last_error`, servi à l'administrateur du tenant seul
        // (`destinations_list`), garde le texte du moteur comme avant.
        let refus = |conn: &Connection, e: &rusqlite::Error| {
            let _ = conn.execute(
                "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
                params![now_ts, format!("lecture du lot d'événements refusée : {e}"), id],
            );
            crate::bilan_de_tick::aveu_du_moteur(
                crate::bilan_de_tick::cause_sql(e),
                format!(
                    "destinations : lot d'événements d'une destination illisible ({})",
                    crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL
                ),
                &format!("destination {id} : lot d'événements illisible : {e}"),
            )
        };
        let mut stmt = match conn.prepare(&sql) {
            Ok(s) => s,
            Err(e) => return refus(&conn, &e),
        };
        let rows = match stmt.query_map(rusqlite::params_from_iter(all.iter()), |r| {
            Ok(row_to_fwd(
                r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                r.get::<_, Option<String>>(6)?, r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?, r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?, r.get::<_, String>(11)?,
            ))
        }) {
            Ok(r) => r,
            Err(e) => return refus(&conn, &e),
        };
        let mut lus: Vec<FwdEvent> = Vec::new();
        for r in rows {
            match r {
                Ok(ev) => lus.push(ev),
                Err(e) => {
                    // Un événement indécodable ne part pas, et le lot NON PLUS : le filigrane reste en
                    // deçà, la cause est nommée, et le compte remonte au planificateur.
                    let _ = conn.execute(
                        "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
                        params![now_ts, format!("un événement du lot (après id {watermark}) est indécodable, lot non transmis : {e}"), id],
                    );
                    return Mesure::Lue(1);
                }
            }
        }
        lus
    };
    if events.is_empty() {
        // Rien de neuf : on pose last_run (anti-martèlement) SANS toucher au watermark ni compter d'erreur.
        let conn = db.lock();
        let _ = conn.execute("UPDATE destination SET last_run=?1 WHERE id=?2", params![now_ts, id]);
        return Mesure::Lue(0);
    }
    let max_id = events.iter().map(|e| e.id).max().unwrap_or(watermark);
    let count = events.len() as i64;

    // 2) Construction WIRE (HORS lock). Config invalide (ex hec_token manquant) -> last_error, pas d'avance.
    let config: Value = serde_json::from_str(config_json).unwrap_or_else(|_| json!({}));
    let wire = match build_wire(dtype, endpoint, &config, &events) {
        Ok(w) => w,
        Err(e) => {
            let conn = db.lock();
            let _ = conn.execute(
                "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
                params![now_ts, e, id],
            );
            return Mesure::Lue(1); // le lot de CETTE destination est abandonné : porté par `last_error` ET compté
        }
    };

    // 3) ENVOI (HORS lock writer — le réseau ne bloque JAMAIS l'ingest). Send-only : la réponse du sink
    //    n'est JAMAIS renvoyée à un appelant (seul le statut sert à décider succès/échec).
    match transport(&wire) {
        Ok(status) if transport_ok(status) => {
            // SUCCÈS -> avance le watermark au dernier id du lot (at-least-once : `id > watermark` exclut
            // désormais ce lot -> jamais de ré-envoi infini ; un crash avant ce COMMIT re-enverra le lot).
            //
            // `P10.20-w` — LE FILIGRANE EST COMPTÉ. Avant, `let _ =` : une écriture refusée (ou sans effet) laissait le
            // filigrane en deçà, le MÊME lot repartait vers le puits externe à chaque tick, et la fonction rendait
            // `Lue(0)` sans que `last_ok`/`last_error` n'en disent rien. Désormais : une ligne écrite, ou le lot de
            // cette destination est compté abandonné (`Lue(1)`) et la cause du moteur est journalisée avec
            // l'identifiant de la destination — jamais l'endpoint ni un événement.
            let conn = db.lock();
            let ecrit = conn.execute(
                "UPDATE destination SET watermark=?1, last_run=?2, last_ok=?2, last_error=NULL, last_count=?3 WHERE id=?4",
                params![max_id, now_ts, count, id],
            );
            match ecrit {
                Ok(1) => {}
                autre => {
                    let cause = match autre { Err(e) => e.to_string(), Ok(n) => format!("{n} ligne(s) écrite(s) au lieu d'une") };
                    // `P10.33-h` — l'UPDATE refusé portait aussi `last_run` et `last_error` : sans une seconde écriture
                    // ÉTROITE, la destination restait due à chaque tick et la console ne voyait rien. Celle-ci pose
                    // l'échéance et l'aveu ; si elle refuse aussi, la même ligne de journal le dit.
                    let consigne = conn.execute(
                        "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
                        params![now_ts, FILIGRANE_NON_ECRIT_APRES_ENVOI, id],
                    );
                    let suite = match consigne {
                        Ok(1) => "last_run et last_error écrits, le même lot repartira à la prochaine échéance".to_string(),
                        Err(e) => format!("last_run et last_error NON ÉCRITS non plus, le même lot repartira au prochain tick : {e}"),
                        Ok(n) => format!("last_run et last_error NON ÉCRITS non plus, le même lot repartira au prochain tick : {n} ligne(s) écrite(s) au lieu d'une"),
                    };
                    eprintln!("[plume] destination {id} : lot transmis au puits mais filigrane NON ÉCRIT : {cause} ; {suite}");
                    return Mesure::Lue(1); // un lot transmis dont la marque manque : compté au bilan du planificateur
                }
            }
        }
        Ok(status) => {
            // Statut non-2xx : ÉCHEC. Watermark GELÉ (rejouable), last_error = statut seul (jamais le corps).
            let conn = db.lock();
            let _ = conn.execute(
                "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
                params![now_ts, format!("sink HTTP {status}"), id],
            );
        }
        Err(e) => {
            // Erreur transport (réseau/TLS/DNS) : watermark GELÉ, last_error = motif (jamais un secret/corps).
            let conn = db.lock();
            let _ = conn.execute(
                "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
                params![now_ts, e, id],
            );
        }
    }
    Mesure::Lue(0)
}

/// TICK FORWARDER (thread dédié, PAR TENANT). Sélectionne les destinations DUES (enabled + intervalle
/// écoulé) -> forward un lot chacune. INERTE si table vide (mode 0 : 0 ligne -> no-op strict, aucun réseau).
/// FAIL-SAFE : chaque destination isolée par catch_unwind (une panne ne stoppe jamais les autres).
///
/// REND SON BILAN (`P4.1-r`) : `Illisible` si la liste des destinations dues n'a pas pu être lue (aucun
/// forward, et rien ne le disait), `Lue(n)` = abandons cumulés des destinations traitées.
pub(crate) fn run_due_destinations(db: &Arc<Mutex<Connection>>, _db_path: &str) -> crate::bilan_de_tick::BilanDeTick {
    let now_ts = now();
    let mut bilan = crate::bilan_de_tick::BilanDuPlanificateur::default();
    let due: Vec<(i64, String, String, String, String, i64, i64)> = {
        let conn = db.lock();
        let mut stmt = match conn.prepare(
            "SELECT id,type,endpoint,config,filter,batch_max,watermark FROM destination \
             WHERE enabled=1 AND (last_run IS NULL OR ?1 - last_run >= interval_s)",
        ) {
            Ok(s) => s,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("destinations", &e),
        };
        let rows = match stmt.query_map(params![now_ts], |r| {
            Ok((
                r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?,
            ))
        }) {
            Ok(r) => r,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("destinations", &e),
        };
        let mut due = Vec::new();
        for r in rows {
            match r {
                Ok(x) => due.push(x),
                Err(_) => bilan.absorber(crate::mesure_environnement::Mesure::Lue(1)), // ligne indécodable : une destination non servie, comptée
            }
        }
        due
    };
    for (id, dtype, endpoint, config_json, filter_json, batch_max, watermark) in due {
        // `P7.20-a` — les cibles inscrites pour CETTE destination (surcouche `config.d`).
        let cibles = cibles_inscrites_de_la_destination(&db.lock(), id, &dtype, &endpoint);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            forward_one_destination(db, id, &dtype, &endpoint, &config_json, &filter_json, batch_max, watermark, now_ts, |w: &Wire| dest_transport_pour_l_objet(w, &cibles))
        }));
        match res {
            Ok(b) => bilan.absorber(b),
            Err(_) => {
                bilan.absorber(crate::mesure_environnement::Mesure::Lue(1));
                let conn = db.lock();
                let _ = conn.execute(
                    "UPDATE destination SET last_run=?1, last_error=?2, error_count=error_count+1 WHERE id=?3",
                    params![now_ts, "panic interne du forwarder (capturé)", id],
                );
            }
        }
    }
    bilan.bilan_de_tick()
}

// ===================================================================================================
// CRUD ADMIN (admin-only serveur + route_min_role Admin + par-tenant req_db). Le blob `config` (secret
// d'auth) n'est JAMAIS projeté (has_auth seul) ni loggé. Create/enable/delete LEDGERISÉ (fail-closed).
// ===================================================================================================
pub(crate) async fn destinations_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Response {
    if !au.is_admin() {
        return forbidden("réservé admin");
    }
    crate::req_conn!(st, au, conn);
    // `config` (secret) JAMAIS projeté -> has_auth booléen (hec_token/auth_header non vide). `filter`
    // (non secret) est renvoyé (l'UI l'affiche/édite). watermark + error_count = observabilité du lag.
    //
    // `P10.7-f` (rang 4, vague b) — LA LISTE DES DESTINATIONS EST ENTIÈRE OU AVOUÉE. Avant :
    // `.map(|rows| rows.flatten().collect()).unwrap_or_default()` et `Err(_) => Vec::new()` — une
    // destination dont la ligne ne se décode pas (`filter` corrompu, `last_error` non textuel, colonne de
    // migration que la connexion qui sert ne voit pas encore) disparaissait. Une destination absente se
    // lit « rien n'est exporté vers là », et c'est la lecture sur laquelle on décide qu'un flux n'existe
    // pas : le forward CONTINUE pourtant (le balayage de sortie lit la table, pas cette vue), donc la
    // console montrerait un périmètre de sortie plus petit que le réel — et son `watermark` et son
    // `error_count`, qui sont l'observabilité du lag, deviendraient invisibles pour ce sink-là.
    //
    // POURQUOI UN 5xx NOMMÉ : le corps est un TABLEAU NU (`Json(Value::Array(..))`) — aucune clé où poser
    // l'aveu, et `web/destinations.js:24` reçoit et itère un tableau (`fetchInto`, qui écrit la cause dans
    // le panneau sur non-2xx). Forme identique à `idp_providers_list` (rang un) et à `ai_providers_list`
    // ci-dessus : un refus qui NOMME sa cause, jamais un tableau court servi en 200.
    let lues: rusqlite::Result<Vec<Value>> = conn
        .prepare(
            "SELECT id,type,name,enabled,endpoint,config,filter,batch_max,interval_s,watermark,last_run,last_ok,last_error,last_count,error_count \
             FROM destination ORDER BY id",
        )
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                let cfg: String = r.get(5)?;
                let has_auth = serde_json::from_str::<Value>(&cfg).ok()
                    .map(|v| ["hec_token", "auth_header"].iter().any(|k| v.get(*k).and_then(|x| x.as_str()).map(|s| !s.is_empty()).unwrap_or(false)))
                    .unwrap_or(false);
                let filter: String = r.get(6)?;
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "type": r.get::<_, String>(1)?,
                    "name": r.get::<_, String>(2)?,
                    "enabled": r.get::<_, i64>(3)? != 0,
                    "endpoint": r.get::<_, String>(4)?,
                    "filter": serde_json::from_str::<Value>(&filter).unwrap_or_else(|_| json!({})),
                    "batch_max": r.get::<_, i64>(7)?,
                    "interval_s": r.get::<_, i64>(8)?,
                    "watermark": r.get::<_, i64>(9)?,
                    "last_run": r.get::<_, Option<i64>>(10)?,
                    "last_ok": r.get::<_, Option<i64>>(11)?,
                    "last_error": r.get::<_, Option<String>>(12)?,
                    "last_count": r.get::<_, i64>(13)?,
                    "error_count": r.get::<_, i64>(14)?,
                    "has_auth": has_auth,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
    match lues {
        Ok(list) => Json(Value::Array(list)).into_response(),
        Err(_) => server_err(crate::handlers::liste_bornee::CAUSE_LISTE_ILLISIBLE),
    }
}

/// L'endpoint tel qu'il peut ENTRER DANS UN JOURNAL — l'autorité privée de son userinfo.
///
/// DÉRIVÉ, JAMAIS ÉNUMÉRÉ : la fonction ne connaît aucun schéma ni aucun hôte. Elle borne l'AUTORITÉ
/// (ce qui suit `://` jusqu'au premier `/`, `?` ou `#`) et, si celle-ci porte un `@`, remplace tout ce
/// qui précède le DERNIER `@` par un marqueur. Le dernier `@` est le bon séparateur : c'est celui que
/// `ssrf_split_authority` retient déjà pour isoler l'hôte, et un `@` peut légitimement figurer dans un
/// mot de passe. Une URL sans `@` traverse INCHANGÉE — le caviardage ne doit pas rendre illisible ce
/// qui n'a rien à cacher.
pub(crate) fn endpoint_sans_credence(url: &str) -> String {
    let Some(deb) = url.find("://") else { return url.to_string() };
    let deb = deb + 3;
    let fin = url[deb..].find(['/', '?', '#']).map(|i| deb + i).unwrap_or(url.len());
    let autorite = &url[deb..fin];
    match autorite.rfind('@') {
        None => url.to_string(),
        Some(a) => format!("{}{}{}", &url[..deb], format_args!("<credence caviardee>@{}", &autorite[a + 1..]), &url[fin..]),
    }
}

pub(crate) async fn destination_create(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    if !au.is_admin() {
        return forbidden("réservé admin");
    }
    let dtype = b.get("type").and_then(|x| x.as_str()).unwrap_or("webhook").to_string();
    if !dest_type_ok(&dtype) {
        return bad_req("type non supporté (syslog | hec | webhook | s3 | kafka)");
    }
    let endpoint = b.get("endpoint").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    if !dest_endpoint_ok(&dtype, &endpoint) {
        return refus_d_un_endpoint("endpoint invalide (webhook/hec: http(s):// ; syslog: tcp://host:port ; cible métadonnées interdite)", &dtype, &endpoint);
    }
    // FILTRE : valide AVANT persistance (fail-closed). Vide -> {} = tous les events (feed complet).
    let filter_v = b.get("filter").cloned().unwrap_or_else(|| json!({}));
    let filt = DestFilter::from_json(&filter_v);
    if let Err(e) = filt.validate() {
        return bad_req(e);
    }
    let name = b.get("name").and_then(|x| x.as_str()).unwrap_or("Destination").to_string();
    // enabled:false par défaut (l'admin CONFIGURE avant d'ouvrir la vanne d'exfil).
    let enabled = b.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false) as i64;
    let interval_s = b.get("interval_s").and_then(|x| x.as_i64()).unwrap_or(30).max(5);
    let batch_max = b.get("batch_max").and_then(|x| x.as_i64()).unwrap_or(500).clamp(1, DEST_BATCH_HARD_MAX);
    // config = blob secret (auth). Accepte un objet OU une chaîne JSON (comme notifier).
    let config = match b.get("config") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => "{}".to_string(),
    };
    crate::req_conn!(st, au, conn);
    // GOUVERNANCE : création + audit fail-closed (data-exfil surface). Le blob `config` (secret d'auth) n'est
    // JAMAIS logué : l'audit ne porte que type/name/enabled + un booléen has_auth, et l'endpoint CAVIARDÉ.
    //
    // POURQUOI CAVIARDÉ — MESURÉ le 2026-08-29. Cette phrase disait « endpoint » tout court, et elle était
    // honnête sur `config` tout en étant AVEUGLE à l'endpoint lui-même : `ssrf_split_authority`
    // (`daemon/src/ledger.rs`) RETIRE le userinfo avant de valider, donc une URL portant `utilisateur:secret@`
    // passe `ssrf_guard`, passe `dest_endpoint_ok`, et partait VERBATIM dans les trois écritures d'audit
    // ci-dessous. Le journal d'audit est tamper-evident et non purgeable : un secret qui y entre n'en sort
    // JAMAIS. Le geste manquant n'était pas un refus — refuser une URL créditée casserait les sinks qui
    // s'authentifient ainsi — c'était de ne pas RECOPIER ce qu'on n'a pas besoin d'inscrire.
    let endpoint_pour_audit = endpoint_sans_credence(&endpoint);
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "destinations", &format!("création de la destination '{name}'"), CAUSE_DESTINATION_NON_CREEE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let has_auth = serde_json::from_str::<Value>(&config).ok()
        .map(|v| ["hec_token", "auth_header"].iter().any(|k| v.get(*k).and_then(|x| x.as_str()).map(|s| !s.is_empty()).unwrap_or(false)))
        .unwrap_or(false);
    let outcome: rusqlite::Result<i64> = (|| {
        conn.execute(
            "INSERT INTO destination(type,name,enabled,endpoint,config,filter,batch_max,interval_s,created) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![dtype, name, enabled, endpoint, config, filter_v.to_string(), batch_max, interval_s, now()],
        )?;
        let id = conn.last_insert_rowid();
        audit_config_change(
            &conn,
            "config.destination.create",
            &format!("destination de sortie '{name}' ({dtype} -> {endpoint_pour_audit}) créée par {}", au.name),
            3,
            &format!("SORTIE de données : destination '{name}' ({dtype}, enabled={}, endpoint={endpoint_pour_audit}) créée par {} — la donnée SOC peut désormais quitter le périmètre vers ce sink", enabled != 0, au.name),
            &json!({ "id": id, "type": dtype, "enabled": enabled != 0, "endpoint": endpoint_pour_audit, "has_auth": has_auth, "actor": au.name }).to_string(),
        )?;
        Ok(id)
    })();
    match outcome {
        Ok(id) => rendre_apres_validation(&conn, "destinations", &format!("création de la destination '{name}'"), CAUSE_DESTINATION_NON_CREEE, || {
            Json(json!({ "id": id, "enabled": enabled != 0 })).into_response()
        }),
        // `P10.29-l` — phrase fixe, cause du moteur au journal seul avec l'identifiant de corrélation : jamais le nom,
        // l'endpoint ni le secret de la destination.
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            servir_l_echec_de_la_transaction_d_audit("[destinations]", "création d'une destination", &e)
        }
    }
}

// `P10.25-g`, `P10.26-x` — LES `COMMIT` DES DESTINATIONS DE SORTIE SONT JUGÉS. La forme d'avant rendait 200 ou 204 sur une
// transaction que la base n'avait pas prise et la laissait ouverte sur l'écrivain ; l'envoi manuel taisait sa trace perdue.
/// `P10.25-g` — destination non créée : le `COMMIT` de ce geste refusé.
pub(crate) const CAUSE_DESTINATION_NON_CREEE: &str = "DESTINATION NON CRÉÉE : la base n'a pas validé la transaction \
     (COMMIT refusé) et l'a annulée — aucune destination n'est écrite, aucune donnée ne partira vers elle, et aucune \
     trace n'est écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_DESTINATION_NON_CREEE_TRANSACTION_NON_OUVERTE: &str = "DESTINATION NON CRÉÉE : la base n'a \
     pas pris la transaction de la création (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante \
     sur l'écrivain) — RIEN n'est écrit : aucune destination n'est écrite, aucune donnée ne partira vers elle, et \
     aucune trace n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";
/// `P10.25-g` — destination inchangée : le `COMMIT` de ce geste refusé.
pub(crate) const CAUSE_DESTINATION_INCHANGEE: &str = "DESTINATION INCHANGÉE : la base n'a pas validé la transaction \
     (COMMIT refusé) et l'a annulée — elle garde sa cible, son filtre, son secret et son activation d'avant (une \
     destination que vous désactiviez envoie toujours), et aucune trace n'est écrite. Réessayez ; si le refus \
     persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_DESTINATION_INCHANGEE_TRANSACTION_NON_OUVERTE: &str = "DESTINATION INCHANGÉE : la base n'a \
     pas pris la transaction de la modification (BEGIN refusé : verrou tenu, ou transaction d'un autre geste \
     pendante sur l'écrivain) — RIEN n'est écrit : elle garde sa cible, son filtre, son secret et son activation \
     d'avant (une destination que vous désactiviez envoie toujours), et aucune trace n'est écrite. Réessayez ; s'il \
     est refusé encore, l'écrivain est occupé ou bloqué.";
/// `P10.20-l` — la destination visée par une modification n'a pas été lue (la forme d'avant : 404 « destination
/// introuvable ») : rien n'est écrit. Ni `BEGIN` ni `COMMIT` : aucune transaction n'a été refusée, la lecture manque.
pub(crate) const CAUSE_DESTINATION_INCHANGEE_NON_LUE: &str = "DESTINATION INCHANGÉE : la base n'a pas rendu cette \
     destination — ce n'est PAS « destination introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : \
     si elle existe, elle garde sa cible, son filtre, son secret et son activation d'avant (une destination que vous \
     désactiviez envoie toujours), et aucune trace n'est écrite. Réessayez ; si le refus persiste, la table des \
     destinations est illisible.";
/// `P10.25-g` — destination non supprimée : le `COMMIT` de ce geste refusé.
pub(crate) const CAUSE_DESTINATION_NON_SUPPRIMEE: &str = "DESTINATION NON SUPPRIMÉE : la base n'a pas validé la \
     transaction (COMMIT refusé) et l'a annulée — elle est toujours là et ENVOIE TOUJOURS les données hors du \
     périmètre, et aucune trace n'est écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine \
     ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_DESTINATION_NON_SUPPRIMEE_TRANSACTION_NON_OUVERTE: &str = "DESTINATION NON SUPPRIMÉE : la \
     base n'a pas pris la transaction du retrait (BEGIN refusé : verrou tenu, ou transaction d'un autre geste \
     pendante sur l'écrivain) — RIEN n'est écrit : elle est toujours là et ENVOIE TOUJOURS les données hors du \
     périmètre, et aucune trace n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";
/// AVEU `P10.20-l` (vague AK) — la destination à envoyer à la main n'a pas été lue : rien n'est envoyé.
pub(crate) const CAUSE_ENVOI_MANUEL_NON_FAIT_NON_LU: &str = "ENVOI MANUEL NON FAIT : la base n'a pas rendu cette \
     destination — ce n'est PAS « destination introuvable ou désactivée », c'est une lecture qui n'a pas eu lieu. RIEN \
     n'est envoyé : aucun événement ne part vers le puits, son filigrane n'avance pas, et aucune trace n'est écrite. \
     Réessayez ; si le refus persiste, la table des destinations est illisible.";
/// `P10.26-x` — l'envoi manuel a eu lieu, mais sa trace d'audit n'a pas été écrite (champ `trace_non_ecrite` de la réponse).
pub(crate) const CAUSE_TRACE_DE_L_ENVOI_MANUEL_NON_ECRITE: &str = "TRACE NON ÉCRITE : l'envoi manuel a eu lieu (ce \
     qui est parti est parti), mais la base n'a pas pris sa trace d'audit — le registre ne dit pas qui l'a déclenché \
     ni combien d'events ont quitté le périmètre. Le journal du démon nomme le refus.";
/// `P10.20-b` (rang deux) — l'envoi manuel a eu lieu, mais l'état de la destination n'a pas pu être RELU après coup
/// (champ `etat_non_relu` de la réponse ; `ok`, `forwarded`, `watermark` et `last_error` valent alors `null`). La
/// ligne d'audit le dit aussi : ni compte ni filigrane n'y sont affirmés.
pub(crate) const CAUSE_ETAT_DE_L_ENVOI_MANUEL_NON_RELU: &str = "ÉTAT NON RELU : l'envoi manuel a eu lieu (ce qui est \
     parti est parti), mais la base n'a pas rendu l'état de la destination après coup — ni le nombre d'events partis, \
     ni le filigrane atteint, ni l'issue du lot ne sont établis. Ce n'est PAS « zéro event » : relisez la liste des \
     destinations, qui porte l'état enregistré.";
/// `P10.20-b` (rang deux) — la relecture d'après envoi ne trouve PLUS la destination (`QueryReturnedNoRows`) : elle a
/// été supprimée pendant l'envoi. Distincte de `CAUSE_ETAT_DE_L_ENVOI_MANUEL_NON_RELU`, dont le renvoi vers la liste
/// serait faux ici — la liste ne porte plus cette destination.
pub(crate) const CAUSE_DESTINATION_SUPPRIMEE_PENDANT_L_ENVOI: &str = "ÉTAT NON RELU : l'envoi manuel a eu lieu (ce qui \
     est parti est parti), mais la destination n'existe plus dans la base après coup — elle a été supprimée pendant \
     l'envoi. Ni le nombre d'events partis, ni le filigrane atteint, ni l'issue du lot ne sont établis, et la liste des \
     destinations ne les porte plus : la trace d'audit de l'envoi (event `plume-config`) reste la seule mention.";

pub(crate) async fn destination_update(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>, Json(b): Json<Value>) -> Response {
    if !au.is_admin() {
        return forbidden("réservé admin");
    }
    // Valide AVANT écriture : type/endpoint/filtre cohérents si fournis. On a besoin du type EFFECTIF
    // (fourni ou existant) pour valider l'endpoint.
    crate::req_conn!(st, au, conn);
    let lu = conn.query_row("SELECT type FROM destination WHERE id=?1", params![id], |r| r.get::<_, String>(0)).optional();
    // `P10.20-l` — trois issues : lu, la modification suit ; absente, le 404 d'avant ; lecture ratée, 503 nommé, RIEN
    // n'est écrit (le type, qui juge l'endpoint contre la garde SSRF, n'est pas établi), la cause du moteur au journal seul.
    let cur_type: String = match lu {
        Ok(Some(t)) => t,
        Ok(None) => return not_found("destination introuvable"),
        Err(e) => {
            eprintln!("[destinations] WARN modification de la destination #{id} refusée : la destination n'a pas pu être lue ({e})");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_DESTINATION_INCHANGEE_NON_LUE);
        }
    };
    let eff_type = b.get("type").and_then(|x| x.as_str()).unwrap_or(&cur_type).to_string();
    if b.get("type").is_some() && !dest_type_ok(&eff_type) {
        return bad_req("type non supporté");
    }
    if let Some(ep) = b.get("endpoint").and_then(|x| x.as_str()) {
        if !dest_endpoint_ok(&eff_type, ep.trim()) {
            return refus_d_un_endpoint("endpoint invalide pour ce type de sink", &eff_type, ep);
        }
    }
    if let Some(f) = b.get("filter") {
        if let Err(e) = DestFilter::from_json(f).validate() {
            return bad_req(e);
        }
    }
    // GOUVERNANCE : mutation + audit fail-closed. Le blob `config` (secret) n'est JAMAIS logué -> l'audit
    // note un booléen `secret_set` + les NOMS des champs modifiés (jamais leurs valeurs).
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "destinations", &format!("modification de la destination #{id}"), CAUSE_DESTINATION_INCHANGEE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<()> = (|| {
        if let Some(v) = b.get("name").and_then(|x| x.as_str()) {
            conn.execute("UPDATE destination SET name=?1 WHERE id=?2", params![v, id])?;
        }
        if let Some(v) = b.get("type").and_then(|x| x.as_str()) {
            conn.execute("UPDATE destination SET type=?1 WHERE id=?2", params![v, id])?;
        }
        if let Some(v) = b.get("endpoint").and_then(|x| x.as_str()) {
            conn.execute("UPDATE destination SET endpoint=?1 WHERE id=?2", params![v.trim(), id])?;
        }
        if let Some(v) = b.get("enabled").and_then(|x| x.as_bool()) {
            conn.execute("UPDATE destination SET enabled=?1 WHERE id=?2", params![v as i64, id])?;
        }
        if let Some(v) = b.get("interval_s").and_then(|x| x.as_i64()) {
            conn.execute("UPDATE destination SET interval_s=?1 WHERE id=?2", params![v.max(5), id])?;
        }
        if let Some(v) = b.get("batch_max").and_then(|x| x.as_i64()) {
            conn.execute("UPDATE destination SET batch_max=?1 WHERE id=?2", params![v.clamp(1, DEST_BATCH_HARD_MAX), id])?;
        }
        if let Some(v) = b.get("filter") {
            conn.execute("UPDATE destination SET filter=?1 WHERE id=?2", params![v.to_string(), id])?;
        }
        // CONFIG (secret d'auth) : mise à jour UNIQUEMENT si fournie ET non vide/`{}` -> config omise = conserver
        // l'existant (jamais d'écrasement par vide). Jamais renvoyée, jamais loggée.
        let mut secret_set = false;
        if let Some(cv) = b.get("config") {
            let cs = match cv { Value::String(s) => s.clone(), Value::Null => String::new(), v => v.to_string() };
            let trimmed = cs.trim();
            if !trimmed.is_empty() && trimmed != "{}" {
                conn.execute("UPDATE destination SET config=?1 WHERE id=?2", params![cs, id])?;
                secret_set = true;
            }
        }
        let changed: Vec<&str> = ["name", "type", "endpoint", "enabled", "interval_s", "batch_max", "filter"].iter().copied().filter(|k| b.get(*k).is_some()).collect();
        audit_config_change(
            &conn,
            "config.destination.update",
            &format!("destination #{id} modifiée ({}{}) par {}", changed.join(","), if secret_set { ",config" } else { "" }, au.name),
            3,
            &format!("destination de sortie #{id} modifiée (champs: {}{}) par {}", changed.join(","), if secret_set { ", auth rotatée" } else { "" }, au.name),
            &json!({ "id": id, "changed": changed, "secret_set": secret_set, "actor": au.name }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        Ok(()) => rendre_apres_validation(&conn, "destinations", &format!("modification de la destination #{id}"), CAUSE_DESTINATION_INCHANGEE, || {
            Json(json!({ "ok": true })).into_response()
        }),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            servir_l_echec_de_la_transaction_d_audit("[destinations]", &format!("modification de la destination #{id}"), &e)
        }
    }
}

pub(crate) async fn destination_delete(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    if !au.is_admin() {
        return forbidden("réservé admin");
    }
    crate::req_conn!(st, au, conn);
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "destinations", &format!("suppression de la destination #{id}"), CAUSE_DESTINATION_NON_SUPPRIMEE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<()> = (|| {
        conn.execute("DELETE FROM destination WHERE id=?1", params![id])?;
        audit_config_change(
            &conn,
            "config.destination.delete",
            &format!("destination #{id} supprimée par {}", au.name),
            3,
            &format!("destination de sortie #{id} supprimée par {}", au.name),
            &json!({ "id": id, "actor": au.name }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        Ok(()) => rendre_apres_validation(&conn, "destinations", &format!("suppression de la destination #{id}"), CAUSE_DESTINATION_NON_SUPPRIMEE, || {
            StatusCode::NO_CONTENT.into_response()
        }),
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            servir_l_echec_de_la_transaction_d_audit("[destinations]", &format!("suppression de la destination #{id}"), &e)
        }
    }
}

/// FLUSH MANUEL : déclenche UN forward+avance IMMÉDIAT (admin-only + fail-safe). RÉUTILISE le chemin de
/// prod `forward_one_destination` (parité stricte). N'ingère rien, ne renvoie NI la réponse du sink NI le
/// secret — seulement { ok, forwarded, last_error } lu APRÈS coup dans la table. spawn_blocking : le réseau
/// n'occupe pas un worker async.
pub(crate) async fn destination_flush(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    if !au.is_admin() {
        return forbidden("réservé admin");
    }
    let __rc = req_db(&st, &au);
    let (row, cibles) = {
        let conn = __rc.lock();
        let row = conn.query_row(
            "SELECT type,endpoint,config,filter,batch_max,watermark FROM destination WHERE id=?1 AND enabled=1",
            params![id],
            |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?,
            )),
        ).optional();
        // `P7.20-a` : les cibles inscrites pour CETTE destination, si la ligne lue les porte encore
        let cibles = match &row { Ok(Some((t, e, ..))) => cibles_inscrites_de_la_destination(&conn, id, t, e), _ => Vec::new() };
        (row, cibles)
    };
    // `P10.20-l` (vague AK) — trois issues (elle rendait `None` sur une absence COMME sur une lecture ratée, `.ok()`) :
    // lue, l'envoi suit ; absente ou désactivée, le 404 d'avant ; lecture ratée, 503 `CAUSE_ENVOI_MANUEL_NON_FAIT_NON_LU`,
    // RIEN n'est envoyé (aucun `forward_one_destination`), la cause du moteur au journal seul avec l'identifiant servi —
    // jamais l'adresse du puits ni sa configuration.
    let (dtype, endpoint, config_json, filter_json, batch_max, watermark) = match row {
        Ok(Some(x)) => x,
        Ok(None) => return not_found("destination introuvable ou désactivée"),
        Err(e) => {
            let (cid, refus) = err_json_et_identifiant(StatusCode::SERVICE_UNAVAILABLE, CAUSE_ENVOI_MANUEL_NON_FAIT_NON_LU);
            eprintln!("[destinations] WARN destination #{id} NON lue pour l'envoi manuel, rien n'est envoyé ({}) : {e}", cid.unwrap_or_default());
            return refus;
        }
    };
    let db = __rc.clone();
    let now_ts = now();
    // Le type part DANS la tâche bloquante (closure `move`) ; l'audit d'après-coup doit encore pouvoir le
    // nommer. C'est une chaîne allowlistée par `dest_type_ok` (≤ 7 octets), pas une valeur libre.
    let dtype_audite = dtype.clone();
    let _ = tokio::task::spawn_blocking(move || {
        forward_one_destination(&db, id, &dtype, &endpoint, &config_json, &filter_json, batch_max, watermark, now_ts, |w: &Wire| dest_transport_pour_l_objet(w, &cibles));
    }).await;
    // Relit l'état APRÈS coup (jamais la réponse du sink).
    // `P10.20-b` (rang deux) — LA RELECTURE EST UN `Result`. Avant : `.unwrap_or((watermark, 0, None))` — une relecture
    // ratée servait « 0 event, watermark inchangé, succès » dans le corps ET dans la ligne d'audit `P11.13-c`, un
    // compte et un filigrane affirmés sans avoir été lus. Désormais `None` = NON RELU : le corps porte
    // `etat_non_relu` et des `null`, la trace dit « NON RELUS ». Le chemin nominal est inchangé octet pour octet.
    let conn = __rc.lock();
    let relu: rusqlite::Result<(i64, i64, Option<String>)> = conn.query_row(
        "SELECT watermark,last_count,last_error FROM destination WHERE id=?1",
        params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    );
    // Deux causes, jamais fusionnées : une ligne DISPARUE (supprimée pendant l'envoi) n'est pas une lecture ratée — le
    // renvoi « relisez la liste » ne vaut que pour la seconde.
    let (etat, cause_non_relu): (Option<(i64, i64, Option<String>)>, &str) = match relu {
        Ok(t) => (Some(t), ""),
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            eprintln!("[destinations] destination #{id} supprimée pendant l'envoi manuel : état NON RELU");
            (None, CAUSE_DESTINATION_SUPPRIMEE_PENDANT_L_ENVOI)
        }
        Err(e) => {
            eprintln!("[destinations] état NON RELU après l'envoi manuel de la destination #{id} : {e}");
            (None, CAUSE_ETAT_DE_L_ENVOI_MANUEL_NON_RELU)
        }
    };
    // GOUVERNANCE (`P11.13-c`) — LE DÉCLENCHEMENT MANUEL D'UNE SORTIE DE DONNÉES EST AUDITÉ (ledger
    // tamper-evident + event `plume-config` non-purgeable), exactement comme le poll manuel d'un
    // connecteur en ENTRÉE (`config.connector.poll`). C'était le SEUL geste de ce module à ne laisser
    // aucune trace, alors que c'est celui dont la trace compte le plus : create/update/delete CONFIGURENT
    // la vanne, `flush` l'OUVRE.
    // POST-COUP, ET NON FAIL-CLOSED : le réseau a déjà eu lieu et ne se rollback pas ; refuser l'action
    // faute d'audit n'annulerait rien. On trace donc l'ACTION opérateur sans jamais tenir le lock writer
    // pendant l'I/O réseau. C'est la MOITIÉ de la discipline des trois sites create/update/delete : eux
    // ROLLBACK la mutation quand l'audit échoue, ici il n'y a rien à rollback — la même nuance que
    // `connector_poll` a déjà tranchée.
    // CE QUI N'Y FIGURE PAS, ET POURQUOI. Ni `endpoint` : `ssrf_split_authority` RETIRE le userinfo avant
    // de valider, donc `https://user:motdepasse@hôte` est un endpoint ACCEPTÉ — le recopier ici écrirait
    // une crédence en clair dans le journal ; l'`id` désigne la destination sans la recopier. Ni `config`
    // (secret d'auth du sink). Ni `last_error` : c'est une chaîne fabriquée à partir de ce que le SINK a
    // répondu — on n'en garde que le BOOLÉEN, comme `connector_poll`, pour que le journal d'audit ne
    // devienne pas un second canal de sortie. Ni aucune donnée d'événement. Restent des valeurs BORNÉES :
    // un i64, un type allowlisté, l'identité AUTHENTIFIÉE (`au.name`, posée par `auth_guard`, jamais un
    // champ du corps de la requête) — les mêmes que les trois sites voisins inscrivent déjà.
    // `forwarded` retombe à 0 quand le lot a ÉCHOUÉ : `last_count` n'est réécrit QUE sur succès, donc le
    // relire tel quel après un échec recopierait le compte d'un envoi PRÉCÉDENT — un chiffre faux dans un
    // journal d'audit est pire qu'un chiffre absent. Le couple watermark avant -> après dit, lui, la
    // frontière exacte de ce qui a quitté le périmètre : égal = rien n'est parti.
    let trace = match &etat {
        Some((wm, lc, le)) => {
            let (wm, lc) = (*wm, *lc);
            let parti = if le.is_none() { lc } else { 0 };
            // `P10.26-x` — LA TRACE EST ÉCRITE APRÈS COUP, ET SON ABSENCE SE DIT. La forme d'avant (`if let Ok(tx) = Txn::begin(..)`
            // puis `let _ = tx.commit()`) taisait un `BEGIN`, un audit ou un `COMMIT` refusé : la réponse était identique à celle
            // d'un envoi tracé. Le refus est désormais au journal, et la réponse porte `trace_non_ecrite`.
            tracer_apres_coup(&conn, "destinations", &format!("envoi manuel de la destination #{id}"), CAUSE_TRACE_DE_L_ENVOI_MANUEL_NON_ECRITE, || {
                audit_config_change(
                    &conn,
                    "config.destination.flush",
                    &format!("SORTIE de données déclenchée à la main sur la destination #{id} ({dtype_audite}) par {} : {parti} event(s), watermark {watermark} -> {wm}", au.name),
                    3,
                    &format!("SORTIE de données : forward MANUEL de la destination #{id} ({dtype_audite}) déclenché par {} — {parti} event(s) ont quitté le périmètre (watermark {watermark} -> {wm})", au.name),
                    &json!({ "id": id, "type": dtype_audite, "forwarded": parti, "watermark_before": watermark, "watermark_after": wm, "ok": le.is_none(), "actor": au.name }).to_string(),
                )
            })
        }
        // NON RELU : la trace dit que l'envoi a été DÉCLENCHÉ (c'est établi) et que son bilan n'a pas été relu — jamais
        // un compte ni un filigrane d'arrivée qu'on n'a pas lus. `watermark_before` reste : il a été LU avant l'envoi.
        // Le REGISTRE garde la distinction que fait le corps : ligne disparue ou relecture ratée (`motif_non_relu`).
        None => {
            let motif = if cause_non_relu == CAUSE_DESTINATION_SUPPRIMEE_PENDANT_L_ENVOI { "destination supprimée pendant l'envoi" } else { "relecture en échec" };
            tracer_apres_coup(&conn, "destinations", &format!("envoi manuel de la destination #{id}"), CAUSE_TRACE_DE_L_ENVOI_MANUEL_NON_ECRITE, || {
                audit_config_change(
                    &conn,
                    "config.destination.flush",
                    &format!("SORTIE de données déclenchée à la main sur la destination #{id} ({dtype_audite}) par {} : compte et watermark NON RELUS après l'envoi ({motif} ; watermark avant : {watermark})", au.name),
                    3,
                    &format!("SORTIE de données : forward MANUEL de la destination #{id} ({dtype_audite}) déclenché par {} — compte d'events partis et watermark atteint NON RELUS après l'envoi ({motif} ; watermark avant : {watermark})", au.name),
                    &json!({ "id": id, "type": dtype_audite, "forwarded": null, "watermark_before": watermark, "watermark_after": null, "ok": null, "etat_non_relu": true, "motif_non_relu": motif, "actor": au.name }).to_string(),
                )
            })
        }
    };
    let mut corps = match etat {
        Some((wm, lc, le)) => json!({ "ok": le.is_none(), "forwarded": lc, "watermark": wm, "last_error": le }),
        None => json!({ "ok": null, "forwarded": null, "watermark": null, "last_error": null, "etat_non_relu": cause_non_relu }),
    };
    if let Err(cause) = trace {
        corps["trace_non_ecrite"] = json!(cause);
    }
    Json(corps).into_response()
}

/// TRANSPORT RÉEL SANS OBJET : aucune cible inscrite, tout est jugé de l'API — la forme qu'un témoin appelle sur un
/// `Wire` écrit à la main. Absent du binaire livré.
#[cfg(test)]
pub(crate) fn dest_transport(w: &Wire) -> Result<u16, String> {
    dest_transport_pour_l_objet(w, &[])
}
