//! Playbooks (réponse automatisée) : listing `playbooks_list`, CRUD/test des playbooks, rendu de
//! cellule `playbook_cell`, et l'exécuteur périodique `run_playbooks`.
//! Extrait de main.rs (refactor split #25 — byte-identique).
use crate::*;
use crate::handlers::transaction_validee::{ouvrir_la_transaction_du_geste, rendre_apres_validation};

/// Durée PAR DÉFAUT du ban posé par un playbook `ban_ip` (colonne `ban_ttl_s` NULL), telle que les exécuteurs la
/// posent : `--duration` CrowdSec et TTL du blocage HTTP natif partagent `NETBAN_ACTION_TTL_S` (voir
/// `action_command` et `netban_upsert_sans_raccourcir`). `P11.25-a` : un playbook peut porter sa propre durée (`ban_ttl_s`).
/// fail2ban applique la durée de son jail, nft ne pose pas d'expiration : ces deux cas sont NOMMÉS dans la
/// phrase, pas chiffrés. `P11.25-a` : plus aucun appelant hors tests (la phrase passe par
/// `action_consequence_pour_la_duree`) — la référence des témoins qui confrontent la phrase aux exécuteurs.
#[cfg(test)]
pub(crate) fn ban_duration_hours() -> i64 {
    NETBAN_ACTION_TTL_S / 3600
}

/// La CONSÉQUENCE d'un `action_kind`, en une phrase : ce que l'interrupteur « actif » d'un playbook ARME.
/// `P11.2-b` : une case à cocher qui active un ban d'IP ne se lisait pas ; la phrase est servie avec la liste
/// pour que la surface n'invente pas la durée. Vocabulaire fermé = celui d'`action_kind_valid`.
/// La durée par défaut (`NETBAN_ACTION_TTL_S`) ; la phrase d'un playbook précis passe par
/// `action_consequence_pour_la_duree` avec sa durée effective. `P11.25-a` : plus aucun appelant hors tests (la liste
/// sert la phrase de la durée effective de chaque playbook).
#[cfg(test)]
pub(crate) fn action_consequence(kind: &str) -> String {
    action_consequence_pour_la_duree(kind, NETBAN_ACTION_TTL_S)
}

/// `P11.25-a` — une durée de ban dite à l'exploitant : en heures quand elle en est un nombre entier (`4 h`, la
/// forme d'avant), en minutes sinon quand elle en est un (`90 min`), en secondes autrement (`45 s`).
pub(crate) fn duree_de_ban_lisible(duree_s: i64) -> String {
    if duree_s % 3600 == 0 {
        format!("{} h", duree_s / 3600)
    } else if duree_s % 60 == 0 {
        format!("{} min", duree_s / 60)
    } else {
        format!("{duree_s} s")
    }
}

/// `P11.25-a` — la conséquence d'un `action_kind` pour la durée EFFECTIVE du playbook (`ban_ttl_s`, sinon le
/// défaut). La phrase dit qui applique cette durée et qui ne l'applique pas : CrowdSec, le blocage HTTP natif et
/// l'agent d'un hôte distant (`collectors/respond.sh`) qui sait lire le JSON (il demande alors la file sous
/// `Accept: application/x-ndjson` et pose `ban_ttl_s`, en nft dans le set à expiration `blocklist_ttl`) ; un agent
/// sans lecteur JSON, ou face à un central qui sert du TSV, garde sa propre durée (`PLUME_BAN_DURATION`) et le dit ;
/// un agent antérieur pose en nft dans `blocklist` sans expiration ; fail2ban garde la durée de son jail ; le
/// responder local du central pose en nft sans expiration. La même phrase vaut pour la durée par défaut. Tenue à
/// l'octet par `DBP_PHRASE_DEFAUT` et `DBP_PHRASE_90_MIN` (`tests/duree_de_ban_du_playbook_et_panneaux_sans_valeur_vide.rs`) ;
/// la console dit la même chose (`web/detection_admin.js` `note_vide`, `web/help_registry.js`, `web/i18n.js`,
/// `web/index.html` `pb-ban-ttl`).
pub(crate) fn action_consequence_pour_la_duree(kind: &str, duree_s: i64) -> String {
    match kind {
        "ban_ip" => format!(
            "bannit l'IP source pendant {} (CrowdSec, blocage HTTP natif ou agent d'un hôte distant qui lit le JSON ; sinon l'agent garde sa propre durée, PLUME_BAN_DURATION, et un agent antérieur sur nft bannit jusqu'à unban ; fail2ban : durée du jail ; nft du central : jusqu'à unban) sur chaque hôte qui l'a vue dans la fenêtre",
            duree_de_ban_lisible(duree_s)
        ),
        "unban_ip" => "lève le ban de l'IP source sur chaque hôte qui l'a vue dans la fenêtre".to_string(),
        "kill_pid" => "termine le processus cible (SIGTERM) sur le central".to_string(),
        "stop_service" => "arrête le service cible (systemctl stop) sur le central".to_string(),
        other => format!("action « {other} » hors vocabulaire : refusée à l'exécution"),
    }
}

/// `P10.21-e` — LA CADENCE DE L'ORDONNANCEUR DE DÉTECTION, déclarée UNE fois : la boucle de règles
/// (`server/boucles_de_fond.rs`, `spawn_rule_scheduler`) dort ce nombre de secondes entre deux tours, et
/// le plancher de fenêtre des playbooks la lit. Deux tours sont donc séparés d'AU MOINS cette durée,
/// quel que soit l'`interval_s` d'un playbook : un intervalle plus court (zéro, négatif, ou entre un et
/// dix-neuf) n'est jamais tenu plus souvent qu'à chaque tour.
pub(crate) const TOUR_DE_DETECTION_S: u64 = 20;

/// `P10.21-e` — LE PLANCHER DE LA FENÊTRE DE DÉDUPLICATION D'UN PLAYBOOK. La seule chose qui empêche un
/// playbook dont la règle est encore vraie de poser une SECONDE riposte (et de ré-armer un ban) au
/// passage suivant est la déduplication, qui ne regarde que les ripostes des `window_s` dernières
/// secondes. Deux passages sont séparés d'au moins `interval_s`, et d'au moins un tour d'ordonnanceur :
/// une fenêtre plus courte que cet écart minimal oublie la riposte précédente avant le passage suivant.
/// Règle retenue : `window_s >= max(interval_s, TOUR_DE_DETECTION_S)`.
///
/// CE QUE CE PLANCHER NE TIENT PAS SEUL : il couvre l'écart MINIMAL entre deux passages, pas l'écart
/// réel. Un playbook n'est resélectionné qu'au premier tour où `now - last_run >= interval_s` ; les
/// tours se suivent à `TOUR_DE_DETECTION_S` PLUS la durée du travail du tour (le sommeil est placé
/// après), donc l'écart réel peut dépasser `interval_s` d'à peu près la durée d'un tour entier — et
/// aucune marge FIXE ne borne cette durée. C'est donc la déduplication elle-même qui couvre l'écart
/// réel : `debut_de_la_deduplication_du_playbook` la fait remonter jusqu'au passage précédent.
///
/// POURQUOI LE PLANCHER RESTE À L'ÉCRITURE : `window_s` est AUSSI la fenêtre DEMANDÉE de la requête de
/// détection (`rule_sql`) et de celle des hôtes d'un ban. À l'exécution, une fenêtre POSITIVE est planchée
/// pour toutes deux (`P10.31-k`, `fenetre_effective_du_playbook`) : la fenêtre réellement cherchée n'est donc
/// pas celle que la ligne enregistrée affiche, et le refus évite cet écart silencieux. Une fenêtre NULLE OU
/// NÉGATIVE n'est pas planchée : elle veut dire « sans borne » (tout l'historique) pour la requête comme pour
/// les hôtes, et le refus le dit aussi. Suivre le levier élargit la
/// recherche : le scan coûte plus et un seuil (`count > N`) porte sur une durée plus longue. Le refus le dit.
///
/// Fonction PURE, appelée par la création, la modification et l'import d'overlay, et lue par la liste
/// pour SIGNALER les lignes déjà sous le plancher sans les modifier.
/// Le refus est NOMMÉ : il cite `window_s`, `interval_s`, le plancher et le levier.
pub(crate) fn juger_le_plancher_de_fenetre_du_playbook(window_s: i64, interval_s: i64) -> Result<(), String> {
    let plancher = interval_s.max(TOUR_DE_DETECTION_S as i64);
    if window_s >= plancher {
        return Ok(());
    }
    let levier = if window_s >= TOUR_DE_DETECTION_S as i64 {
        format!("portez window_s à au moins {plancher} s, ou ramenez interval_s à {window_s} s au plus")
    } else {
        format!(
            "portez window_s à au moins {plancher} s (l'ordonnanceur passe toutes les {TOUR_DE_DETECTION_S} s : \
             abaisser interval_s sous cette durée ne rapproche pas les passages)"
        )
    };
    Err(format!(
        "FENÊTRE DE DÉDUPLICATION SOUS LE PLANCHER : window_s = {window_s} s est plus court que l'écart minimal \
         entre deux passages du playbook (interval_s = {interval_s} s, tour de l'ordonnanceur = {TOUR_DE_DETECTION_S} s, \
         plancher = {plancher} s). window_s est aussi la fenêtre de la requête de détection et des hôtes d'un ban : \
         positive et sous cet écart, l'exécution la porterait d'office au plancher, et la ligne enregistrée \
         n'afficherait pas la fenêtre réellement cherchée ; nulle ou négative, elle veut dire sans borne (tout \
         l'historique) pour la requête comme pour les hôtes. Porter une fenêtre positive au plancher élargit d'autant \
         la recherche (scan plus coûteux, un seuil de comptage porte sur une durée plus longue) ; une fenêtre sans \
         borne la rétrécit au contraire. Levier : {levier}."
    ))
}

/// `P10.31-k` — LA FENÊTRE EFFECTIVE D'UN PLAYBOOK : `max(window_s, interval_s, TOUR_DE_DETECTION_S)`.
/// Le plancher jugé à l'écriture (`juger_le_plancher_de_fenetre_du_playbook`) n'arrête pas toutes les voies
/// d'armement : une dérogation d'activation réappliquée au démarrage (overlay `config.d` coupé) ou une ligne
/// posée avant le plancher arme une fenêtre plus courte que l'écart entre deux passages. Décision retenue :
/// pas de refus au démarrage, la fenêtre est planchée À L'EXÉCUTION, la même pour la déduplication et la
/// requête de détection et la recherche des hôtes d'un ban — aucun événement tombé entre deux passages
/// n'échappe à tous les passages, et la cible trouvée l'est avec ses hôtes.
/// Fonction PURE, sans débordement (`max` seul).
pub(crate) fn fenetre_effective_du_playbook(window_s: i64, interval_s: i64) -> i64 {
    window_s.max(interval_s.max(TOUR_DE_DETECTION_S as i64))
}

/// `P10.31-k` — LA FENÊTRE DE LA REQUÊTE DE DÉTECTION D'UN PASSAGE, passée à `rule_sql`. Une fenêtre
/// positive est planchée (`fenetre_effective_du_playbook`). Une fenêtre NULLE OU NÉGATIVE veut dire « sans
/// borne » pour `rule_sql` (tout l'historique) : elle couvre déjà l'écart entre deux passages, la plancher
/// rétrécirait la recherche — elle reste telle quelle. Fonction PURE, lue par `run_playbooks`.
pub(crate) fn fenetre_de_requete_du_playbook(window_s: i64, interval_s: i64) -> i64 {
    if window_s <= 0 {
        return window_s;
    }
    fenetre_effective_du_playbook(window_s, interval_s)
}

/// `P10.31-k` — LE DÉBUT DE LA RECHERCHE DES HÔTES D'UN BAN (`SELECT DISTINCT host … ts >= ?`). Même fenêtre
/// que la requête de détection (`fenetre_de_requete_du_playbook`) : une cible trouvée par la fenêtre planchée
/// l'est avec les hôtes qui l'ont vue. Fenêtre nulle ou négative = sans borne, comme `rule_sql` (début 0).
/// Arithmétique SATURÉE. Fonction PURE, lue par `run_playbooks`.
pub(crate) fn debut_des_hotes_du_ban(now_ts: i64, window_s: i64, interval_s: i64) -> i64 {
    let fenetre = fenetre_de_requete_du_playbook(window_s, interval_s);
    if fenetre <= 0 {
        return 0;
    }
    now_ts.saturating_sub(fenetre)
}

/// `P10.21-e` — LE DÉBUT DE LA FENÊTRE DE DÉDUPLICATION D'UN PASSAGE. La fenêtre nominale commence à
/// `now_ts - window_s`. Si le passage PRÉCÉDENT de ce playbook (`last_run` lu AVANT la pose du nouveau
/// marqueur — ses ripostes portent exactement cet horodatage) est plus ancien que ce début, la fenêtre
/// remonte jusqu'à lui : la riposte qu'il a posée est toujours vue par le passage qui le suit, quel que
/// soit le dépassement dû à la durée des tours. L'extension est BORNÉE : un passage précédent plus
/// ancien que `now_ts - window_s - max(interval_s, TOUR_DE_DETECTION_S)` n'est pas « le passage d'avant »
/// au sens de l'ordonnancement (démon arrêté, playbook coupé puis rallumé) — la fenêtre reste alors la
/// nominale, pour qu'une riposte périmée ne retienne pas une riposte due.
///
/// LE PLANCHER EST AUSSI TENU ICI, À L'EXÉCUTION. La fenêtre nominale de déduplication est
/// `max(window_s, interval_s, TOUR_DE_DETECTION_S)`, pas `window_s` seul : une ligne sous le plancher
/// peut être ARMÉE sans qu'aucun geste juge sa fenêtre (fichier `config.d` coupé puis dérogation
/// d'activation réappliquée au démarrage, ligne posée avant le plancher). `P10.31-k` : la requête de
/// détection prend la MÊME fenêtre (`fenetre_effective_du_playbook`), voir `fenetre_de_requete_du_playbook`.
/// Arithmétique SATURÉE : le juge admet `window_s = interval_s = i64::MAX`, qui déborderait sinon.
/// Fonction PURE, lue par `run_playbooks` (requête de déduplication).
pub(crate) fn debut_de_la_deduplication_du_playbook(now_ts: i64, window_s: i64, interval_s: i64, passage_precedent: Option<i64>) -> i64 {
    let ecart_minimal = interval_s.max(TOUR_DE_DETECTION_S as i64);
    let fenetre = fenetre_effective_du_playbook(window_s, interval_s);
    let nominal = now_ts.saturating_sub(fenetre);
    let borne = nominal.saturating_sub(ecart_minimal);
    match passage_precedent {
        Some(precedent) if precedent >= borne => nominal.min(precedent),
        _ => nominal,
    }
}

// `P10.25-g` — LES `COMMIT` DES PLAYBOOKS SONT JUGÉS : un refus rend l'une de ces causes en 503, la transaction fermée.
/// `P10.25-g` — playbook non créé : le `COMMIT` de ce geste refusé.
pub(crate) const CAUSE_PLAYBOOK_NON_CREE: &str = "PLAYBOOK NON CRÉÉ : la base n'a pas validé la transaction (COMMIT \
     refusé) et l'a annulée — aucun playbook n'est écrit, aucune riposte ne sera posée par lui, et aucune trace \
     n'est écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_PLAYBOOK_NON_CREE_TRANSACTION_NON_OUVERTE: &str = "PLAYBOOK NON CRÉÉ : la base n'a pas pris \
     la transaction de la création (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : aucun playbook n'est écrit, aucune riposte ne sera posée par lui, et aucune \
     trace n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";
/// `P10.25-g` — playbook inchangé : le `COMMIT` de ce geste refusé.
pub(crate) const CAUSE_PLAYBOOK_INCHANGE: &str = "PLAYBOOK INCHANGÉ : la base n'a pas validé la transaction (COMMIT \
     refusé) et l'a annulée — il garde sa requête, son action et son activation d'avant, et aucune trace n'est \
     écrite. Réessayez ; si le refus persiste, la base est en lecture seule, pleine ou verrouillée.";
/// `P10.28-d` — le `BEGIN` de ce geste refusé (la forme d'avant rendait une réponse générique et taisait le journal).
pub(crate) const CAUSE_PLAYBOOK_INCHANGE_TRANSACTION_NON_OUVERTE: &str = "PLAYBOOK INCHANGÉ : la base n'a pas pris \
     la transaction de la modification (BEGIN refusé : verrou tenu, ou transaction d'un autre geste pendante sur \
     l'écrivain) — RIEN n'est écrit : il garde sa requête, son action et son activation d'avant, et aucune trace \
     n'est écrite. Réessayez ; s'il est refusé encore, l'écrivain est occupé ou bloqué.";
/// `P10.20-b` (rang deux) — le mode global n'a pas pu être lu pour la liste des playbooks (champ `mode_non_lu` ;
/// `mode` vaut alors `null`). Même règle que `mode_get` : aucune ligne = mode jamais posé = `observe` établi.
pub(crate) const CAUSE_MODE_DES_PLAYBOOKS_NON_LU: &str = "MODE NON LU : la base n'a pas rendu le mode global \
     (`plume_mode`) — la liste ne peut pas dire si un playbook actif PROPOSE (observation) ou EXÉCUTE (actif). Ce \
     n'est PAS « observation » : tenez le déploiement pour possiblement ARMÉ tant que le mode n'est pas relu.";

// `P10.20-l` — UNE LECTURE RATÉE D'UN PLAYBOOK N'EST PAS UNE ABSENCE. La modification et la suppression lisaient leur
// ligne par `match … { Ok(x) => x, Err(_) => return not_found(…) }` : une ligne qui ne se convertit pas, ou la table
// retirée, se servait 404 « playbook introuvable » — un playbook toujours ARMÉ (riposte `ban_ip`, `kill_pid`…) se disait
// inexistant. Décision par défaut (vague AE) : trois issues — lue, le geste suit ; absente, le 404 d'avant ; lecture
// ratée, 503 nommé, RIEN n'est écrit (ni modifié, ni désactivé, ni supprimé, aucune élévation jugée), la cause du moteur
// au journal seul, avec l'identifiant du playbook — jamais sa requête. Ces phrases ne nomment ni `BEGIN` ni `COMMIT` :
// aucune transaction n'a été refusée, c'est la lecture qui manque.

/// `P10.20-l` — la ligne du playbook à modifier n'a pas été lue : rien n'est modifié.
pub(crate) const CAUSE_PLAYBOOK_INCHANGE_NON_LU: &str = "PLAYBOOK INCHANGÉ : la base n'a pas rendu ce playbook — ce \
     n'est PAS « playbook introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : s'il existe, il garde \
     sa requête, son action, sa fenêtre et son activation d'avant, et aucune trace n'est écrite. Réessayez ; si le refus \
     persiste, la table des playbooks est illisible.";

/// `P10.20-l` — la ligne du playbook à supprimer n'a pas été lue : rien n'est supprimé ni désactivé.
pub(crate) const CAUSE_PLAYBOOK_NON_SUPPRIME_NON_LU: &str = "PLAYBOOK NON SUPPRIMÉ : la base n'a pas rendu ce playbook \
     — ce n'est PAS « playbook introuvable », c'est une lecture qui n'a pas eu lieu. RIEN n'est écrit : s'il existe, il \
     n'est ni supprimé ni désactivé, ce qu'il arme reste armé, et aucune trace n'est écrite. Réessayez ; si le refus \
     persiste, la table des playbooks est illisible.";

/// AVEU `P10.20-l` (vague AI) — la ligne du playbook à essayer (dry-run) n'a pas été lue : aucune requête exécutée.
pub(crate) const CAUSE_PLAYBOOK_NON_ESSAYE_NON_LU: &str = "ESSAI DU PLAYBOOK NON FAIT : la base n'a pas rendu ce \
     playbook — ce n'est PAS « playbook introuvable », c'est une lecture qui n'a pas eu lieu. Aucune requête n'est \
     exécutée et aucune cible n'est rendue ; l'essai n'écrit jamais rien. Réessayez ; si le refus persiste, la table \
     des playbooks est illisible.";


/// `P11.25-a` — LA DURÉE DE BAN DEMANDÉE est refusée : ni entier, ni dans la borne. Phrase fixe (aucune valeur
/// reçue n'y est recopiée), servie en 400 par la création et la modification, AVANT toute écriture.
pub(crate) const CAUSE_DUREE_DE_BAN_REFUSEE: &str = "DURÉE DE BAN REFUSÉE : ban_ttl_s est un nombre ENTIER de \
     secondes, d'une seconde à 31536000 (365 jours), ou null pour la durée par défaut (4 h). Une valeur \
     décimale, textuelle, nulle, négative ou au-delà d'un an n'est ni arrondie ni remplacée : RIEN n'est écrit.";

/// `P11.25-a` — LA DURÉE DE BAN D'UN CORPS DE CRÉATION OU DE MODIFICATION. Trois issues, jamais une valeur
/// remplacée : champ ABSENT = `Ok(None)` (création : NULL, la durée par défaut ; modification : inchangée) ;
/// `null` = `Ok(Some(None))` (retour explicite à la durée par défaut) ; entier dans `1..=BAN_TTL_MAX_S` =
/// `Ok(Some(Some(n)))`. Tout le reste (décimal, même `3600.0`, texte, booléen, zéro, négatif, au-delà de la
/// borne) = `Err(CAUSE_DUREE_DE_BAN_REFUSEE)`. Fonction PURE.
pub(crate) fn duree_de_ban_demandee(b: &Value) -> Result<Option<Option<i64>>, &'static str> {
    match b.get("ban_ttl_s") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        // `as_i64` ne rend un entier que d'un nombre JSON entier : `3600.0`, `"3600"` et `true` tombent dans `None`.
        Some(v) => match v.as_i64().map(|n| (n, duree_de_ban_effective(Some(n)))) {
            Some((n, Ok(_))) => Ok(Some(Some(n))),
            _ => Err(CAUSE_DUREE_DE_BAN_REFUSEE),
        },
    }
}

pub(crate) async fn playbooks_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    crate::req_conn!(st, au, conn);
    // `P10.7-f` (rang 2) — LA LISTE DES PLAYBOOKS EST ENTIÈRE OU AVOUÉE. Avant : DEUX `unwrap()` (une panique
    // n'est pas un aveu, et sur l'écrivain partagé elle se propage) puis `rows.flatten().collect()` — un
    // playbook dont la ligne ne se décode pas DISPARAISSAIT de la liste, avec sa `consequence` EFFECTIVE
    // (`observe` = propose / `active` = exécute). C'est la vue où l'on vérifie « qu'est-ce qui peut bannir
    // tout seul ici » : un playbook `ban_ip` avalé se lit « aucune réponse automatique n'est armée » pendant
    // qu'elle l'est. Soldé en bloc ; sur échec, l'aveu du dépôt (`corps_de_liste_illisible`) autour des deux
    // champs qui ne DÉRIVENT PAS de cette lecture (`mode` a sa propre lecture, `ban_duration_s` de tête est la
    // durée PAR DÉFAUT, une constante ; `P11.25-a` : chaque ligne porte la durée EFFECTIVE de son playbook) — les taire n'apprendrait rien et priverait la console de son bandeau de mode.
    let lues: rusqlite::Result<Vec<Value>> = conn
        .prepare("SELECT id,name,enabled,query,is_soql,action_kind,interval_s,window_s,last_run,managed,ban_ttl_s FROM playbook ORDER BY id")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                let action_kind = r.get::<_, String>(5)?;
                let (interval_s, window_s) = (r.get::<_, i64>(6)?, r.get::<_, i64>(7)?);
                // `P11.25-a` — la durée PROPRE (`ban_ttl_s`, NULL = défaut) et la durée EFFECTIVE de CE playbook : une
                // valeur hors borne posée hors des routes rend la ligne illisible (la liste l'avoue), jamais le défaut.
                let ban_ttl_s = r.get::<_, Option<i64>>(10)?;
                let ban_duration_s = duree_de_ban_effective(ban_ttl_s).map_err(|v| rusqlite::Error::IntegralValueOutOfRange(10, v))?;
                // `P10.21-e` — une ligne déjà sous le plancher (posée avant lui) est SIGNALÉE, jamais
                // modifiée : la cause est servie sur la ligne, la valeur enregistrée reste celle-là.
                let sous_le_plancher = juger_le_plancher_de_fenetre_du_playbook(window_s, interval_s).err();
                Ok(json!({
                    "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "enabled": r.get::<_, i64>(2)? != 0,
                    "query": r.get::<_, String>(3)?, "is_soql": r.get::<_, i64>(4)? != 0,
                    "consequence": action_consequence_pour_la_duree(&action_kind, ban_duration_s), "action_kind": action_kind,
                    "ban_ttl_s": ban_ttl_s, "ban_duration_s": ban_duration_s,
                    "interval_s": interval_s, "window_s": window_s, "last_run": r.get::<_, Option<i64>>(8)?,
                    "managed": r.get::<_, i64>(9)?,
                    "fenetre_sous_le_plancher": sous_le_plancher.is_some(), "cause_fenetre_sous_le_plancher": sous_le_plancher
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
    // Le mode global décide si un playbook ON exécute (active) ou propose (observe) : la liste le porte pour
    // que la ligne dise la conséquence EFFECTIVE sans une seconde requête.
    // `P10.20-b` (rang deux) — un mode NON LU n'est pas « observe ». Avant : `.unwrap_or_else(|_| "observe")`, et la
    // console disait « ce playbook PROPOSE » d'un démon peut-être en `active` qui EXÉCUTE. Aucune ligne = mode jamais
    // posé = `observe` ÉTABLI (même règle que `mode_get`) ; une lecture ratée sert `mode: null` + `mode_non_lu`.
    let mode_lu: rusqlite::Result<String> = conn.query_row("SELECT value FROM meta WHERE key='plume_mode'", [], |r| r.get(0));
    let (mode, mode_non_lu): (Value, Option<&str>) = match mode_lu {
        Ok(m) => (json!(m), None),
        Err(rusqlite::Error::QueryReturnedNoRows) => (json!("observe"), None),
        Err(e) => {
            eprintln!("[playbooks] mode global NON LU pour la liste : {e}");
            (Value::Null, Some(CAUSE_MODE_DES_PLAYBOOKS_NON_LU))
        }
    };
    let mut corps = match lues {
        Ok(playbooks) => json!({ "playbooks": playbooks, "mode": mode, "ban_duration_s": NETBAN_ACTION_TTL_S }),
        Err(_) => crate::handlers::liste_bornee::corps_de_liste_illisible(
            json!({ "mode": mode, "ban_duration_s": NETBAN_ACTION_TTL_S }),
            "playbooks",
        ),
    };
    if let Some(cause) = mode_non_lu {
        corps["mode_non_lu"] = json!(cause);
    }
    Json(corps)
}
pub(crate) async fn playbook_create(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    let is_soql = b.bool_field("is_soql", true);
    let query = b.str_field("query").to_string();
    let action_kind = b.get("action_kind").and_then(|v| v.as_str()).unwrap_or("ban_ip").to_string();
    let window_s = b.i64_field("window_s", 3600);
    // #1c garde-fous #1/#2/#3 : SQL brut=admin + requête compile + action_kind ∈ ENUM FERMÉ — avant écriture.
    if let Err((code, msg)) = validate_detection_content("playbook", is_soql, &query, &action_kind, window_s, &au.role) {
        return err_json(code, msg);
    }
    let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("Playbook").to_string();
    let enabled = b.bool_field("enabled", true) as i64;
    let interval_s = b.i64_field("interval_s", 300);
    // `P10.21-e` — la fenêtre de déduplication couvre l'écart minimal entre deux passages, avant écriture.
    if let Err(cause) = juger_le_plancher_de_fenetre_du_playbook(window_s, interval_s) {
        return err_json(StatusCode::BAD_REQUEST, cause);
    }
    // `P11.25-a` — la durée de ban demandée : absente ou null = NULL (la durée par défaut) ; hors borne = 400.
    let ban_ttl_s = match duree_de_ban_demandee(&b) {
        Ok(d) => d.flatten(),
        Err(cause) => return err_json(StatusCode::BAD_REQUEST, cause),
    };
    crate::req_conn!(st, au, conn);
    // #1c garde-fous #4/#6 : INSERT managed=2 (ad-hoc UI) + audit #1b, transaction fail-closed.
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "playbooks", "création d'un playbook", CAUSE_PLAYBOOK_NON_CREE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<i64> = (|| {
        conn.execute(
            // DURCISSEMENT : `created_by_role` marque l'AUTEUR -> run_playbooks n'auto-approuve
            // (mode active) QUE les playbooks admin-authored. `validate_detection_content` garantit déjà que seul
            // un admin arrive ici pour un playbook à action destructive ; ce marquage DOUBLE la garde (défense
            // en profondeur : même un playbook editor résiduel resterait pending/dry_run en mode active).
            "INSERT INTO playbook(name,enabled,query,is_soql,action_kind,interval_s,window_s,managed,created_by_role,ban_ttl_s) VALUES(?1,?2,?3,?4,?5,?6,?7,2,?8,?9)",
            params![name, enabled, query, is_soql as i64, action_kind, interval_s, window_s, au.role, ban_ttl_s],
        )?;
        let id = conn.last_insert_rowid();
        audit_config_change(
            &conn, "config.playbook.create",
            &format!("playbook '{name}' (#{id}) créé par {}", au.name), 2,
            &format!("playbook de réponse '{name}' (action {action_kind}) créé par {}", au.name),
            &json!({ "op": "create", "kind": "playbook", "id": id, "name": name, "action_kind": action_kind, "is_soql": is_soql, "actor": au.name }).to_string(),
        )?;
        Ok(id)
    })();
    match outcome {
        Ok(id) => rendre_apres_validation(&conn, "playbooks", "création d'un playbook", CAUSE_PLAYBOOK_NON_CREE, || {
            Json(json!({ "id": id, "managed": 2 })).into_response()
        }),
        // `P10.29-l` — phrase fixe au client, cause du moteur au journal seul (le geste, jamais la requête ni le nom).
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            servir_l_echec_de_la_transaction_d_audit("[playbooks]", "création d'un playbook", &e)
        }
    }
}
pub(crate) async fn playbook_update(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>, Json(b): Json<Value>) -> Response {
    use rusqlite::OptionalExtension;
    crate::req_conn!(st, au, conn);
    // `P10.20-l` — trois issues : lue, le geste suit ; absente, le 404 d'avant ; lecture ratée, 503
    // `CAUSE_PLAYBOOK_INCHANGE_NON_LU` AVANT tout jugement (élévation editor -> SQL brut, `managed`, action) : rien n'est
    // écrit, la cause du moteur au journal seul.
    let cur = conn.query_row(
        "SELECT is_soql,query,window_s,action_kind,managed,name,interval_s,enabled FROM playbook WHERE id=?1",
        params![id],
        |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?, r.get::<_, i64>(4)?, r.get::<_, String>(5)?, r.get::<_, i64>(6)?, r.get::<_, i64>(7)? != 0)),
    ).optional();
    let (cur_soql, cur_query, cur_window, cur_kind, cur_managed, cur_name, cur_interval, cur_enabled) = match cur {
        Ok(Some(x)) => x,
        Ok(None) => return not_found("playbook introuvable"),
        Err(e) => {
            eprintln!("[playbooks] WARN playbook #{id} NON lu pour la modification, rien n'est modifié : {e}");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_PLAYBOOK_INCHANGE_NON_LU);
        }
    };
    // #1c garde-fous #1/#2/#3 : valeurs EFFECTIVES post-PATCH ; anti-contournement editor->SQL brut ; la
    // requête compile ; action_kind effectif ∈ ENUM FERMÉ.
    let eff_soql = b.get("is_soql").and_then(|x| x.as_bool()).unwrap_or(cur_soql);
    let eff_query = b.get("query").and_then(|x| x.as_str()).map(|s| s.to_string()).unwrap_or(cur_query);
    let eff_window = b.get("window_s").and_then(|x| x.as_i64()).unwrap_or(cur_window);
    let eff_kind = b.get("action_kind").and_then(|x| x.as_str()).map(|s| s.to_string()).unwrap_or(cur_kind);
    if let Err((code, msg)) = validate_detection_content("playbook", eff_soql, &eff_query, &eff_kind, eff_window, &au.role) {
        return err_json(code, msg);
    }
    // `P10.21-e` — le plancher juge les valeurs EFFECTIVES (requête fusionnée avec la ligne), et seulement
    // quand la requête CHANGE `window_s` ou `interval_s` : un playbook posé sous le plancher avant lui
    // reste désactivable, renommable et modifiable sur ses autres champs — le refuser là empêcherait
    // précisément de couper ce qu'il arme. « Change » et non « porte » : le formulaire de la console
    // renvoie les deux champs à chaque enregistrement, inchangés le plus souvent.
    // ARMER est jugé aussi : passer une ligne ÉTEINTE à `enabled:true` (case « Activée » du formulaire)
    // sous le plancher est refusé, comme la bascule de la ligne (`playbook_set_enabled`). Même règle
    // « change » : renvoyer `enabled:true` sur une ligne déjà armée n'arme rien ; la désactiver reste admis.
    let eff_interval = b.get("interval_s").and_then(|x| x.as_i64()).unwrap_or(cur_interval);
    let touche_la_cadence = eff_window != cur_window || eff_interval != cur_interval;
    let arme = !cur_enabled && b.get("enabled").and_then(|x| x.as_bool()) == Some(true);
    if touche_la_cadence || arme {
        if let Err(cause) = juger_le_plancher_de_fenetre_du_playbook(eff_window, eff_interval) {
            return err_json(StatusCode::BAD_REQUEST, cause);
        }
    }
    // `P11.25-a` — la durée de ban demandée : absente = inchangée, null = retour au défaut, hors borne = 400.
    let ban_ttl_demande = match duree_de_ban_demandee(&b) {
        Ok(d) => d,
        Err(cause) => return err_json(StatusCode::BAD_REQUEST, cause),
    };
    // FIX HIGH-1b (bypass adopt-then-toggle) : modifier un playbook BASELINE (seed/builtin managed=0) = ADMIN
    // seul — sinon l'adoption managed=0->2 (plus bas) sert de tremplin à une désactivation editor + ferme le
    // neuter-via-query. Frontière : baseline(0)+overlay(1)=admin ; editor CRUD complet sur SON ad-hoc (managed=2).
    // INVARIANT : `cur_managed != 2` — overlay(1) admin-managé au même titre que le seed(0).
    if cur_managed != 2 && !au.is_admin() {
        return err_json(StatusCode::FORBIDDEN, "modifier un playbook managé (seed/builtin/overlay) est réservé à l'administrateur ; créez plutôt votre propre playbook");
    }
    // FIX HIGH-1 : toggler `enabled` sur un playbook managé (managed=0 seed, managed=1 overlay) = ADMIN seul ; un
    // non-admin ne bascule `enabled` que sur son playbook ad-hoc managed=2. Fail-closed (refuse tout le PATCH).
    // Évalué sur le managed COURANT (avant l'adoption managed=0->2 plus bas).
    let enabled_change = b.get("enabled").and_then(|x| x.as_bool());
    if enabled_change.is_some() && !(au.is_admin() || cur_managed == 2) {
        return err_json(StatusCode::FORBIDDEN, "activer/désactiver une détection managée (seed/overlay) est réservé à l'administrateur");
    }
    // P11.5-d : renommer un playbook adossé à un fichier config.d est REFUSÉ (409), HORS transaction.
    if let Some(n) = b.get("name").and_then(|x| x.as_str()) {
        if let Err((code, msg)) = refuser_le_renommage_d_un_overlay("playbook", cur_managed, &cur_name, n) { return err_json(code, msg); }
    }
    if let Err(refus) = ouvrir_la_transaction_du_geste(&conn, "playbooks", &format!("modification du playbook #{id}"), CAUSE_PLAYBOOK_INCHANGE_TRANSACTION_NON_OUVERTE) {
        return refus;
    }
    let outcome: rusqlite::Result<()> = (|| {
        if let Some(v) = b.get("name").and_then(|x| x.as_str()) { conn.execute("UPDATE playbook SET name=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("query").and_then(|x| x.as_str()) { conn.execute("UPDATE playbook SET query=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("is_soql").and_then(|x| x.as_bool()) { conn.execute("UPDATE playbook SET is_soql=?1 WHERE id=?2", params![v as i64, id])?; }
        if let Some(v) = b.get("action_kind").and_then(|x| x.as_str()) { conn.execute("UPDATE playbook SET action_kind=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("interval_s").and_then(|x| x.as_i64()) { conn.execute("UPDATE playbook SET interval_s=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = b.get("window_s").and_then(|x| x.as_i64()) { conn.execute("UPDATE playbook SET window_s=?1 WHERE id=?2", params![v, id])?; }
        if let Some(v) = ban_ttl_demande { conn.execute("UPDATE playbook SET ban_ttl_s=?1 WHERE id=?2", params![v, id])?; }
        // P11.5-d : la case « Activée » emprunte le MÊME point unique que l'interrupteur de la ligne.
        if let Some(v) = b.get("enabled").and_then(|x| x.as_bool()) {
            conn.execute("UPDATE playbook SET enabled=?1 WHERE id=?2", params![v as i64, id])?;
            persister_derogation_activation(&conn, "playbook", &cur_name, cur_managed, v, &au.name)?;
        }
        // #1c garde-fou #4 : éditer un builtin (managed=0) l'ADOPTE en ad-hoc (managed=2) ; overlay (1) reste 1.
        if cur_managed == 0 { conn.execute("UPDATE playbook SET managed=2 WHERE id=?1", params![id])?; }
        // DURCISSEMENT : ré-affirme l'auteur du CONTENU à chaque édition validée (seul un admin
        // passe validate_detection_content pour un playbook à action destructive) -> autorité d'auto-exécution.
        conn.execute("UPDATE playbook SET created_by_role=?1 WHERE id=?2", params![au.role, id])?;
        audit_config_change(
            &conn, "config.playbook.update",
            &format!("playbook #{id} modifié par {}", au.name), 2,
            &format!("playbook #{id} modifié par {}", au.name),
            &json!({ "op": "update", "kind": "playbook", "id": id, "is_soql": eff_soql, "action_kind": eff_kind, "enabled": enabled_change, "actor": au.name }).to_string(),
        )?;
        Ok(())
    })();
    match outcome {
        Ok(()) => rendre_apres_validation(&conn, "playbooks", &format!("modification du playbook #{id}"), CAUSE_PLAYBOOK_INCHANGE, || {
            Json(reponse_modification_acceptee("Ce playbook", "playbook", cur_managed)).into_response()
        }),
        // `P10.29-l` — phrase fixe au client, cause du moteur au journal seul (le geste et l'identifiant, jamais la requête).
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            servir_l_echec_de_la_transaction_d_audit("[playbooks]", &format!("modification du playbook #{id}"), &e)
        }
    }
}
pub(crate) async fn playbook_delete(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    use rusqlite::OptionalExtension;
    crate::req_conn!(st, au, conn);
    // `P10.20-l` — trois issues : lue, le retrait suit ; absente, le 404 d'avant ; lecture ratée, 503
    // `CAUSE_PLAYBOOK_NON_SUPPRIME_NON_LU` : rien n'est supprimé ni désactivé, la cause du moteur au journal seul.
    let managed = match conn.query_row("SELECT managed FROM playbook WHERE id=?1", params![id], |r| r.get::<_, i64>(0)).optional() {
        Ok(Some(m)) => m,
        Ok(None) => return not_found("playbook introuvable"),
        Err(e) => {
            eprintln!("[playbooks] WARN playbook #{id} NON lu pour la suppression, rien n'est supprimé ni désactivé : {e}");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, CAUSE_PLAYBOOK_NON_SUPPRIME_NON_LU);
        }
    };
    delete_managed_row(&conn, "playbook", "config.playbook", id, managed, &au.name)
}
/// `P10.20-j` — ses refus portent leur statut (ils étaient servis en deux cents `{error}`) : un playbook absent en 404,
/// une requête enregistrée qui ne compile pas pour l'appelant ou ne s'exécute pas en 422 (définition inexploitable), une
/// tâche interrompue en 500. `P10.20-l` (vague AI) — la lecture du playbook a trois issues (elle rendait `None` sur une
/// absence COMME sur une lecture ratée, `.ok()`) : lue, l'essai suit ; absente, le 404 d'avant ; lecture ratée, 503
/// `CAUSE_PLAYBOOK_NON_ESSAYE_NON_LU`, aucune requête exécutée, la cause du moteur au journal seul avec l'identifiant
/// de corrélation servi — jamais la requête du playbook. L'essai reste en lecture seule, aucun 403 n'est décidé.
/// `P10.31-k` (vague AK) — l'essai compile avec la fenêtre du PASSAGE (`fenetre_de_requete_du_playbook(window_s,
/// interval_s)`, celle de `run_playbooks`), pas avec `window_s` brut : une ligne armée sous le plancher montrait des
/// cibles différentes de celles que le passage verrait.
pub(crate) async fn playbook_test(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    use rusqlite::OptionalExtension;
    let row = {
        crate::req_conn!(st, au, conn);
        conn.query_row("SELECT query,is_soql,action_kind,window_s,interval_s FROM playbook WHERE id=?1", params![id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?))).optional()
    };
    let (query, is_soql, kind, window_s, interval_s) = match row {
        Ok(Some(x)) => x,
        Ok(None) => return not_found("playbook introuvable"),
        Err(e) => {
            let (cid, refus) = err_json_et_identifiant(StatusCode::SERVICE_UNAVAILABLE, CAUSE_PLAYBOOK_NON_ESSAYE_NON_LU);
            eprintln!("[playbooks] WARN playbook #{id} NON lu pour l'essai, aucune requête exécutée ({}) : {e}", cid.unwrap_or_default());
            return refus;
        }
    };
    // #45 — DRY-RUN = SURFACE D'APPELANT : cette route est EDITOR+ et RENVOIE les CIBLES de la requête
    // (1re colonne) à l'appelant. Compilée par la porte SYSTÈME `rule_sql`, un playbook `search | table
    // src_ip` restituait les valeurs EN CLAIR à un rôle dont src_ip est masqué (exfiltration directe, pas
    // seulement un oracle). On passe donc par la porte APPELANT (masque #45 résolu DANS la porte).
    let sql = match rule_sql_for_caller(&st, &au, &query, is_soql, fenetre_de_requete_du_playbook(window_s, interval_s)) {
        Ok(s) => s,
        Err(e) => return err_json(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    let db_path = req_db_path(&st, &au);
    let db_path2 = db_path.clone(); // capturé par la closure blocking ; `db_path` reste pour le guard tenant
    match tokio::task::spawn_blocking(move || run_query(&db_path2, &sql)).await {
        Ok(Ok(res)) => {
            let targets: Vec<String> = res.get("rows").and_then(|r| r.as_array())
                .map(|rows| rows.iter().filter_map(|row| row.as_array().and_then(|c| c.first()).map(playbook_cell)).filter(|t| !t.is_empty()).collect())
                .unwrap_or_default();
            let valides = targets.iter().filter(|t| action_valid(&kind, t, &db_path).is_ok()).count();
            Json(json!({ "action_kind": kind, "targets": targets, "valides": valides })).into_response()
        }
        Ok(Err(e)) => err_json(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(_) => server_err("exécution échouée"),
    }
}

/// `P10.20-w` — CE QUE L'ÉCRITURE DU MARQUEUR DE PASSAGE REND. Le marqueur `last_run` n'est pas une
/// note : il est la SEULE chose qui retire un playbook de la sélection des dus
/// (`WHERE enabled=1 AND (last_run IS NULL OR ?1-last_run>=interval_s)`). Non écrit, le playbook
/// reste dû, et le tour suivant le réévalue — requête de sélection des cibles comprise.
///
/// POURQUOI UN TYPE NOMMÉ PLUTÔT QU'UN `Result<usize, _>` — même arbitrage que `RiposteMiseEnFile`
/// (`handlers/mise_en_file_de_riposte.rs`) : un `Result` offre `.ok()` et `.unwrap_or(0)`, et c'est
/// précisément le repli qui a fait passer « la base n'a rien pris » pour « le marqueur est posé ».
/// Les trois issues ne se confondent pas, et aucune ne se tire du type sans avoir été nommée.
pub(crate) enum PassageDuPlaybook {
    /// Le marqueur est écrit : ce playbook ne sera pas resélectionné avant son intervalle.
    Marque,
    /// Aucune ligne ne porte cet identifiant — le playbook a été supprimé entre la sélection des dus
    /// et la pose du marqueur. Absence ÉTABLIE : rien n'est perdu, il n'y a plus rien à exécuter.
    PlaybookDisparu,
    /// L'écriture n'a pas eu lieu — la cause est portée. Le playbook reste dû AVEC son état d'avant.
    NonMarque(String),
}

/// Marque le passage d'un playbook, et compte les lignes écrites avant de conclure quoi que ce soit.
pub(crate) fn marquer_le_passage_du_playbook(conn: &Connection, id: i64, now_ts: i64) -> PassageDuPlaybook {
    match conn.execute("UPDATE playbook SET last_run=?1 WHERE id=?2", params![now_ts, id]) {
        Ok(0) => PassageDuPlaybook::PlaybookDisparu,
        Ok(_) => PassageDuPlaybook::Marque,
        Err(e) => PassageDuPlaybook::NonMarque(e.to_string()),
    }
}

/// `P10.20-w` — ce que la surface lit quand le marqueur de passage n'a pas été écrit.
pub(crate) const CAUSE_MARQUEUR_DE_PASSAGE_NON_ECRIT: &str =
    "MARQUEUR DE PASSAGE NON ÉCRIT : le playbook reste DÛ avec son état d'avant, donc le tour suivant \
     le réévaluera. Aucune riposte n'est posée ni aucun blocage armé sur ce tour-ci : la même \
     évaluation, rejouée, en poserait une SECONDE dès que la fenêtre de déduplication du playbook est \
     plus courte que l'écart entre deux tours.";

/// `P10.20-l` (vague AK) — le détail d'un tick de playbooks AVEUGLE parce que le mode (`meta.plume_mode`) n'a pas été
/// lu : rien n'est évalué, et ce n'est pas « observe ».
pub(crate) const DETAIL_DU_TICK_DE_PLAYBOOKS_MODE_NON_LU: &str = "playbooks : mode (plume_mode) NON LU — aucun \
     playbook évalué ni riposte posée ce tick ; ce n'est PAS « observe », les playbooks restent dus";

/// Extrait la cible d'une cellule (1re colonne d'une ligne de playbook) : string ou nombre.
pub(crate) fn playbook_cell(c: &Value) -> String {
    if let Some(s) = c.as_str() {
        s.to_string()
    } else if c.is_null() {
        String::new()
    } else {
        c.to_string()
    }
}

/// `P11.25-a` — LA DURÉE PROPRE QU'UN PLAYBOOK FAIT PORTER À SA RIPOSTE, depuis sa colonne `ban_ttl_s` lue : pour un
/// `ban_ip`, la colonne jugée par `duree_de_ban_effective` (NULL = `Ok(None)`, la durée par défaut ; dans la borne =
/// `Ok(Some(n))` ; hors borne = `Err` avec la valeur lue, jamais remplacée) ; pour tout autre genre, `Ok(None)` quelle
/// que soit la colonne — une riposte qui ne bannit pas n'a pas de durée de ban, et une colonne hors borne posée hors
/// des routes ne la retient pas. Fonction PURE, appelée par la lecture de `run_playbooks`.
pub(crate) fn duree_propre_d_un_ban_du_playbook(action_kind: &str, propre: Option<i64>) -> Result<Option<i64>, i64> {
    if action_kind != "ban_ip" {
        return Ok(None);
    }
    duree_de_ban_effective(propre)?;
    Ok(propre)
}

/// `P11.25-a` — le point de reprise de `poser_la_riposte_du_playbook`.
pub(crate) const POINT_DE_LA_RIPOSTE_ET_DE_SA_DUREE: &str = "riposte_du_playbook_et_sa_duree";

/// `P11.25-a` — LA MISE EN FILE D'UNE RIPOSTE DE PLAYBOOK, AVEC SA DURÉE DE BAN PROPRE. Sans durée propre
/// (`None` : playbook à `ban_ttl_s` NULL, ou action autre que `ban_ip`), c'est `mettre_une_riposte_en_file`, telle
/// quelle. Avec une durée, la ligne et sa colonne `ban_ttl_s` sont écrites TOUT OU RIEN sous un `SAVEPOINT` (même
/// forme que `write_alert_to_lookup`) : la durée doit écrire SA ligne (`Ok(1)`) ; un refus, un `Ok(0)` ou une
/// libération refusée annulent la ligne entière et rendent `NonEcrite` — une riposte ne part jamais avec la durée
/// par défaut à la place de celle de son playbook. Une annulation refusée elle-même laisse le point ouvert : la
/// sonde des transactions orphelines du tour suivant le voit (`ecrivain_sonde_avant_les_ecritures`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn poser_la_riposte_du_playbook(
    conn: &Connection,
    ts: i64,
    kind: &str,
    cible: &str,
    statut: &str,
    simulation: i64,
    motif: &str,
    hote: Option<&str>,
    duree_propre: Option<i64>,
) -> crate::handlers::mise_en_file_de_riposte::RiposteMiseEnFile {
    use crate::handlers::mise_en_file_de_riposte::{mettre_une_riposte_en_file, RiposteMiseEnFile};
    let Some(duree) = duree_propre else {
        return mettre_une_riposte_en_file(conn, ts, kind, cible, statut, simulation, None, motif, hote);
    };
    const POINT: &str = POINT_DE_LA_RIPOSTE_ET_DE_SA_DUREE;
    if let Err(e) = conn.execute_batch(&format!("SAVEPOINT {POINT}")) {
        return RiposteMiseEnFile::NonEcrite(format!("point de reprise de la riposte non ouvert : {e}"));
    }
    let ecrire = || -> Result<i64, String> {
        let id = match mettre_une_riposte_en_file(conn, ts, kind, cible, statut, simulation, None, motif, hote) {
            RiposteMiseEnFile::Posee(id) => id,
            RiposteMiseEnFile::NonEcrite(cause) => return Err(cause),
        };
        match conn.execute("UPDATE action SET ban_ttl_s=?1 WHERE id=?2", params![duree, id]) {
            Ok(1) => {}
            Ok(n) => return Err(format!("durée du ban non écrite sur la riposte ({n} ligne(s) écrite(s))")),
            Err(e) => return Err(format!("durée du ban non écrite sur la riposte : {e}")),
        }
        conn.execute_batch(&format!("RELEASE {POINT}")).map_err(|e| format!("point de reprise de la riposte non libéré : {e}"))?;
        Ok(id)
    };
    match ecrire() {
        Ok(id) => RiposteMiseEnFile::Posee(id),
        Err(cause) => {
            // Annule les SEULES écritures de ce point et le ferme ; la cause rendue reste celle du premier refus.
            let _ = conn.execute_batch(&format!("ROLLBACK TO {POINT}; RELEASE {POINT}"));
            RiposteMiseEnFile::NonEcrite(cause)
        }
    }
}

/// `P10.31-j` — LES DEUX REPRISES DE VERROU QUI ÉCRIVENT dans `run_playbooks`, nommées pour les témoins.
pub(crate) const SITE_MARQUEUR_APRES_COMPILATION_REFUSEE: &str = "marqueur après compilation refusée";
pub(crate) const SITE_MARQUEUR_ET_RIPOSTES: &str = "marqueur et ripostes";

/// Exécute les playbooks dus : la requête renvoie des CIBLES (1re colonne) -> 1 action par cible.
/// Mode 'observe' -> pending+dry_run (on voit ce qui SERAIT fait) ; 'active' -> approved+réel (auto).
/// REND SON BILAN (`P4.1-r`, même contrat que `run_due_rules`) : `Illisible` si la liste des playbooks dus
/// n'a pas pu être lue, `Lue(n)` = ce que ce tick a ABANDONNÉ, à quelque granularité que ce soit —
/// playbook non évalué (ligne indécodable, compilation refusée, requête de sélection des cibles en
/// échec), hôte d'exécution illisible, déduplication illisible, (`P4.7-d`) CIBLE DONT LA FORME
/// N'EST PAS PORTABLE PAR CE PRODUIT (une `src_ip` IPv6 pour un `ban_ip`, un PID sous le plancher de
/// sûreté) — ce dernier cas était jeté en silence et publiait un tick à « 0 abandon » — et
/// (`P10.20-t`) RIPOSTE DONT LA LIGNE N'A PAS PU ÊTRE ÉCRITE : l'`INSERT` était avalé, et le miroir
/// de ban HTTP s'armait quand même sur une action qui n'existait pas — et (`P10.20-w`) PLAYBOOK DONT
/// LE MARQUEUR DE PASSAGE N'A PAS PU ÊTRE ÉCRIT : le tour est refusé pour ce playbook, qui reste dû.
/// CE QUE `Lue(n)` NE COMPTE PAS, ET C'EST DÉLIBÉRÉ : une cible BIEN FORMÉE que la POLITIQUE refuse
/// (IP protégée, engagement actif). Ce refus-là est écrit, la détection continue, rien n'est perdu.
/// `P10.31-j` — `Illisible`, nommant « playbooks », si l'écrivain porte une transaction orpheline à une reprise de verrou
/// qui écrit (marqueur, ripostes) : rien n'est écrit à cette reprise ni après, le tick s'arrête là.
pub(crate) fn run_playbooks(db: &Arc<Mutex<Connection>>, db_path: &str) -> crate::bilan_de_tick::BilanDeTick {
    let now_ts = now();
    let mut abandonnes = 0u32;
    // `P10.20-l` (vague AK) — LE MODE A TROIS ISSUES. Avant : `.unwrap_or_else(|_| "observe")` — une lecture ratée valait
    // « observe » sans un mot ni un abandon compté, une décision de riposte prise en silence. Ligne absente = « observe »
    // ÉTABLI (le défaut d'avant) ; lecture ratée = tick AVEUGLE (cause dérivée par `cause_sql`, comme `tick_aveugle`,
    // mais le détail nomme le MODE — « liste des éléments dus illisible » serait faux ici) : aucun playbook évalué,
    // rien d'écrit, jamais un `Lue(0)`. Les playbooks restent dus pour le tick suivant.
    let mode: String = {
        use rusqlite::OptionalExtension;
        let conn = db.lock();
        match conn.query_row("SELECT value FROM meta WHERE key='plume_mode'", [], |r| r.get::<_, String>(0)).optional() {
            Ok(Some(m)) => m,
            Ok(None) => "observe".into(),
            Err(e) => {
                // `P10.31-j` — le bilan PUBLIÉ ne porte pas le texte du moteur ; il part au journal du démon.
                return crate::bilan_de_tick::aveu_du_moteur(
                    crate::bilan_de_tick::cause_sql(&e),
                    format!("{DETAIL_DU_TICK_DE_PLAYBOOKS_MODE_NON_LU} ({})", crate::bilan_de_tick::TEXTE_DU_MOTEUR_AU_JOURNAL),
                    &format!("{DETAIL_DU_TICK_DE_PLAYBOOKS_MODE_NON_LU} ({e})"),
                );
            }
        }
    };
    // DURCISSEMENT : on lit AUSSI `created_by_role` -> seuls les playbooks ADMIN-authored
    // s'auto-approuvent en mode active. Colonne NOT NULL DEFAULT 'admin' -> les seeds/overlays/playbooks
    // pré-existants restent auto-exécutables (INVARIANT prod inchangé) ; un playbook editor résiduel NON.
    // #64 : `admin_authored` = AUTORITÉ ADMIN EFFECTIVE de l'auteur ET perm `arm_response` NON retirée
    // (calqué sur la garde d'armement `detection.rs`/`validate_detection_content`). Un rôle composable
    // base=admin (ex. "gov-armer") SANS deny arm_response -> auto-approuve (le #64 lui laisse ARMER) ; AVEC
    // deny arm_response ("gov-noarm") -> reste pending/dry (le deny subsiste ici aussi) ; base non-admin ->
    // jamais. Mode 0 / rôle de base -> byte-identique à `== "admin"` (builtin jamais custom-défini, jamais denied).
    // `P10.21-e` — `interval_s` et le `last_run` d'AVANT ce passage sont lus ici, avant que le marqueur
    // ne soit reposé : ils bornent le début de la déduplication (`debut_de_la_deduplication_du_playbook`).
    // `P11.25-a` — et la durée PROPRE du ban (`ban_ttl_s`, NULL = `NETBAN_ACTION_TTL_S`), jugée par
    // `duree_propre_d_un_ban_du_playbook` : pour un `ban_ip`, une valeur hors borne posée hors des routes rend la ligne
    // indécodable (`IntegralValueOutOfRange`), donc ce playbook non évalué ET compté ; pour tout autre genre la colonne
    // n'est ni jugée ni portée (`None`), le playbook est évalué comme avant v124.
    type PlaybookDu = (i64, String, String, bool, String, i64, bool, i64, Option<i64>, Option<i64>);
    let due: Vec<PlaybookDu> = {
        let conn = db.lock();
        let mut stmt = match conn.prepare("SELECT id,name,query,is_soql,action_kind,window_s,COALESCE(created_by_role,'admin'),interval_s,last_run,ban_ttl_s FROM playbook WHERE enabled=1 AND (last_run IS NULL OR ?1-last_run>=interval_s)") {
            Ok(s) => s,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("playbooks", &e),
        };
        let it = match stmt.query_map(params![now_ts], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)? != 0, r.get::<_, String>(4)?, r.get::<_, i64>(5)?, { let cbr = r.get::<_, String>(6)?; effective_base_role(&cbr) == "admin" && !role_perm_denied(&cbr, "arm_response") }, r.get::<_, i64>(7)?, r.get::<_, Option<i64>>(8)?, { let propre = r.get::<_, Option<i64>>(9)?; duree_propre_d_un_ban_du_playbook(&r.get::<_, String>(4)?, propre).map_err(|v| rusqlite::Error::IntegralValueOutOfRange(9, v))? }))) {
            Ok(it) => it,
            Err(e) => return crate::bilan_de_tick::tick_aveugle("playbooks", &e),
        };
        let mut v: Vec<PlaybookDu> = Vec::new();
        for r in it {
            match r {
                Ok(x) => v.push(x),
                Err(_) => abandonnes += 1, // ligne indécodable : un playbook non évalué, compté
            }
        }
        v
    };
    for (id, name, query, is_soql, kind, window_s, admin_authored, interval_s, passage_precedent, ban_ttl_s) in due {
        // `P11.25-a` — la durée EFFECTIVE de ce playbook (déjà jugée dans la borne à la lecture ci-dessus).
        let duree_du_ban = ban_ttl_s.unwrap_or(NETBAN_ACTION_TTL_S);
        let debut_dedup = debut_de_la_deduplication_du_playbook(now_ts, window_s, interval_s, passage_precedent);
        let sql = match rule_sql(&query, is_soql, fenetre_de_requete_du_playbook(window_s, interval_s)) {
            Ok(s) => s,
            Err(_) => {
                abandonnes += 1;
                // `P10.31-j` — un tour précédent a pu évaluer hors du verrou : sonde reprise avant d'écrire le marqueur.
                let c = match crate::server::boucles_de_fond::ecrivain_sonde_avant_les_ecritures(db, "playbooks", SITE_MARQUEUR_APRES_COMPILATION_REFUSEE) {
                    Ok(c) => c,
                    Err(aveugle) => return aveugle,
                };
                // Le marqueur passe par le MÊME fabricant que le site nominal : un playbook dont la
                // compilation est refusée et dont le marqueur n'entre pas serait recompilé — et
                // recompté — à chaque tour, sans que rien ne le dise. L'abandon est DÉJÀ compté pour
                // la compilation ; seule la cause du marqueur s'ajoute, sous son propre genre.
                // `P10.31-u` — l'abandon est DÉJÀ compté (compilation) : un maillon manquant n'en ajoute pas, il reste
                // à l'aveu de la primitive (sortie d'erreur).
                if let PassageDuPlaybook::NonMarque(cause) = marquer_le_passage_du_playbook(&c, id, now_ts) {
                    ledger_append(&c, "playbook.marqueur-non-ecrit",
                        &format!("playbook:{name} (#{id}) : {CAUSE_MARQUEUR_DE_PASSAGE_NON_ECRIT} ({cause})"))
                        .laisser_a_l_aveu_de_la_primitive();
                }
                continue;
            }
        };
        // DURCISSEMENT 3b — l'éval du playbook passe par run_query -> connexion LECTURE SEULE (query_only
        // ON + flag READ_ONLY + garde stmt.readonly()) : la requête de sélection des cibles ne peut QUE lire.
        // Les écritures légitimes (table `action`) se font ensuite sur la connexion principale, hors éval.
        let res = run_query(db_path, &sql);
        // `P10.31-j` — la sélection des cibles a tourné hors du verrou : sonde reprise avant le marqueur et les ripostes.
        let conn = match crate::server::boucles_de_fond::ecrivain_sonde_avant_les_ecritures(db, "playbooks", SITE_MARQUEUR_ET_RIPOSTES) {
            Ok(c) => c,
            Err(aveugle) => return aveugle,
        };
        // `P10.20-w` — LE MARQUEUR DE PASSAGE EST ÉCRIT AVANT TOUT, ET SON ÉCHEC REFUSE LE TOUR. Ce
        // marqueur n'affirme rien des ripostes qui suivent : il commande la SÉLECTION des playbooks
        // dus. Avalé, il laissait ce playbook dû indéfiniment — donc réévalué à chaque tour, requête
        // de cibles comprise — pendant que le bilan du tick publiait « 0 abandon ». La seule chose
        // qui empêchait alors une SECONDE riposte et un SECOND armement était la déduplication, dont
        // la fenêtre est la colonne `window_s` de CE playbook planchée à l'exécution (`P10.21-e`, `P10.31-k` :
        // `fenetre_effective_du_playbook`, que l'écriture ne garantit pas — dérogation du démarrage), et
        // remontée au passage précédent — qui, marqueur non écrit, reste l'ANCIEN). Le tour est donc refusé, la perte comptée, et la réévaluation gardée pour
        // le tour suivant — un état d'ordonnancement qu'on n'a pas su écrire n'arme rien.
        match marquer_le_passage_du_playbook(&conn, id, now_ts) {
            PassageDuPlaybook::Marque => {}
            PassageDuPlaybook::PlaybookDisparu => {
                // Le playbook a été supprimé entre la sélection et la marque : il n'y a plus rien à
                // exécuter, et rien n'est perdu — l'abandon ne se compte pas, la trace le dit. `P10.31-u` — sans
                // abandon par conception, son maillon manquant reste à l'aveu de la primitive.
                ledger_append(&conn, "playbook.disparu",
                    &format!("playbook:{name} (#{id}) retiré entre la sélection des dus et la pose du marqueur — aucune riposte posée"))
                    .laisser_a_l_aveu_de_la_primitive();
                continue;
            }
            PassageDuPlaybook::NonMarque(cause) => {
                abandonnes += 1;
                // `P10.31-u` — abandon DÉJÀ compté ci-dessus : le maillon manquant reste à l'aveu de la primitive.
                ledger_append(&conn, "playbook.marqueur-non-ecrit",
                    &format!("playbook:{name} (#{id}) : {CAUSE_MARQUEUR_DE_PASSAGE_NON_ECRIT} ({cause})"))
                    .laisser_a_l_aveu_de_la_primitive();
                continue;
            }
        }
        // Une sélection de cibles en ÉCHEC n'est pas « aucune cible » : le playbook n'a pas été évalué, compté.
        let rows = match &res {
            Ok(v) => v.get("rows").and_then(|r| r.as_array()).cloned().unwrap_or_default(),
            Err(_) => {
                abandonnes += 1;
                Vec::new()
            }
        };
        for row in rows {
            let target = row.as_array().and_then(|c| c.first()).map(playbook_cell).unwrap_or_default();
            // `P4.7-d` — UNE CIBLE QUE CE PRODUIT NE SAIT PAS PORTER N'EST PAS UN CHOIX DE POLITIQUE.
            // Cette ligne jetait la cible en SILENCE : aucune ligne dans `action`, aucun compteur, et
            // `abandonnes` — qui EST le bilan rendu du tick (`Mesure::Lue`, plus bas) — publiait « 0
            // abandon » sur une riposte qui n'est jamais partie. Le cas est réel et il est MESURÉ :
            // `extract_src_ip` garde un IPv6 nu ENTIER (`ingest/mod.rs`, « un IPv6 nu doit rester
            // entier »), donc `2001:db8::66` arrive dans `event.src_ip`, un playbook `ban_ip` le
            // sélectionne, et `cible_de_ban_acceptee` — la borne d'enforcement v1, IPv4 — le refuse.
            // Tick vert, réponse évaporée, et l'exploitant ne peut pas distinguer « aucune cible » de
            // « cible jetée ».
            // DEUX REFUS TOMBAIENT ICI SOUS UN MÊME `Err`, ET UN SEUL EST UNE PERTE :
            //   * la FORME n'est pas portable (`cible_de_forme_portable` = false) — le produit ne sait
            //     pas exprimer cette cible : c'est une perte de couverture, elle se COMPTE ;
            //   * la POLITIQUE refuse une cible pourtant bien formée (IP protégée, engagement actif) —
            //     délibéré, écrit, et la détection continue (`action_valid_ctx` le dit à son site).
            //     Rien n'est perdu, donc rien n'est compté : compter ici ferait du bilan du tick un
            //     compteur d'IP privées, c'est-à-dire un chiffre que personne ne lirait plus.
            // Le partage est DÉRIVÉ des bornes elles-mêmes, jamais du texte du message de refus.
            if target.is_empty() {
                continue;
            }
            if action_valid(&kind, &target, db_path).is_err() {
                if !crate::handlers::actions::cible_de_forme_portable(&kind, &target) {
                    abandonnes += 1;
                }
                continue;
            }
            // Cible(s) d'exécution : pour un ban d'IP, on agit sur CHAQUE hôte ayant vu cette IP sur
            // la fenêtre (chacun bannit chez lui -> enforcement là où est la menace, pas sur le central).
            // Pour les autres actions (stop_service...) -> central (host NULL).
            let hosts: Vec<Option<String>> = if kind == "ban_ip" || kind == "unban_ip" {
                // Un hôte qu'on ne sait pas lire est un hôte où la réponse ne sera PAS posée : compté comme
                // un abandon (avant, `flatten()` le taisait et la réponse partait « partout » sans lui).
                let mut h: Vec<Option<String>> = Vec::new();
                match conn.prepare("SELECT DISTINCT host FROM event WHERE src_ip=?1 AND ts>=?2 AND host IS NOT NULL AND host<>''") {
                    Ok(mut s) => match s.query_map(params![target, debut_des_hotes_du_ban(now_ts, window_s, interval_s)], |r| r.get::<_, Option<String>>(0)) {
                        Ok(it) => {
                            for r in it {
                                match r {
                                    Ok(x) => h.push(x),
                                    Err(_) => abandonnes += 1,
                                }
                            }
                        }
                        Err(_) => abandonnes += 1,
                    },
                    Err(_) => abandonnes += 1,
                }
                if h.is_empty() {
                    h.push(None); // IP vue sans hôte -> central
                }
                h
            } else {
                vec![None]
            };
            for host in hosts {
                // La déduplication est une LECTURE de la base : si elle échoue, la réponse n'est pas posée à
                // l'aveugle (elle pourrait doubler une action réelle), elle est COMPTÉE comme non posée et
                // retentée au prochain tick — le même sort qu'un hôte illisible ci-dessus (`P4.1-s`).
                let dup: i64 = match conn.query_row(
                    "SELECT COUNT(*) FROM action WHERE kind=?1 AND target=?2 AND IFNULL(host,'')=IFNULL(?3,'') AND ts>=?4",
                    params![kind, target, host, debut_dedup],
                    |r| r.get(0),
                ) {
                    Ok(n) => n,
                    Err(_) => {
                        abandonnes += 1;
                        continue;
                    }
                };
                if dup > 0 {
                    continue;
                }
                // AUTO-APPROVE (approved + dry_run=0 -> exécution réelle par le responder) UNIQUEMENT si mode
                // active ET playbook admin-authored. Un playbook editor résiduel reste pending/dry même en actif
                // (fix HIGH : `/api/mode active` seul ne suffit JAMAIS à exécuter une action posée par un editor).
                let (status, dry) = if mode == "active" && admin_authored { ("approved", 0) } else { ("pending", 1) };
                // `P10.20-t` — LA RIPOSTE EST POSÉE AVANT TOUT ARMEMENT, ET L'ÉCRITURE QUI N'A PAS EU
                // LIEU SE COMPTE. L'ancienne forme avalait cet `INSERT` (`let _ = conn.execute(..)`)
                // puis armait le miroir `net_ban` sur `status`/`dry`, deux variables LOCALES que
                // l'écriture n'avait jamais confirmées : une adresse pouvait être bloquée au niveau
                // HTTP sans qu'AUCUNE ligne n'existe pour l'exécuteur d'hôte, et le tick publiait
                // « 0 abandon » sur une riposte évaporée. La perte entre désormais dans `abandonnes`,
                // au même titre qu'un hôte illisible ou qu'une déduplication non lue (`P4.1-s`) : elle
                // sera re-tentée au prochain tick, et le bilan la DIT.
                // `P11.25-a` — la riposte d'un playbook à durée propre la porte dans la file (`action.ban_ttl_s`), dans la
                // MÊME écriture tout-ou-rien que la ligne (`poser_la_riposte_du_playbook`) : le responder, l'approbation
                // et la voie CrowdSec la relisent. Seul un `ban_ip` la porte : pour une autre riposte, `ban_ttl_s` vaut
                // déjà `None` depuis la lecture (`duree_propre_d_un_ban_du_playbook`), sa ligne reste à NULL quelle que
                // soit la colonne du playbook. Sans durée propre, la mise en file est celle d'avant.
                if let crate::handlers::mise_en_file_de_riposte::RiposteMiseEnFile::NonEcrite(_) =
                    poser_la_riposte_du_playbook(
                        &conn, now_ts, &kind, &target, status, dry, &format!("playbook:{name}"), host.as_deref(), ban_ttl_s,
                    )
                {
                    abandonnes += 1;
                    continue;
                }
                // BAN NATIF PLUME (chantier ② Phase 1) : une réponse ban_ip AUTO-APPROUVÉE (mode actif + playbook
                // admin-authored) ARME AUSSI le blocage HTTP in-process (net_ban) — indépendamment de l'exécuteur
                // (responder local OU agent distant k3s). unban_ip le retire. `action_valid` a déjà écarté les IP
                // protégées / sous engagement en amont (ligne ~219). INERTE hors mode actif (status='pending').
                // OPT-IN : `PLUME_NETBAN_FROM_ACTIONS=1` requis — un auto-approve de
                // playbook ne verrouille PAS l'opérateur au HTTP plume par défaut (anti blast-radius). Canonicalise.
                if netban_from_actions_enabled() && status == "approved" && dry == 0 {
                    // `P4.7-j` — l'UNIQUE canonicaliseur (il REPLIE la forme mappée ; `parse + to_string` non).
                    let canon = match ssrf_norm_ip(target.trim()) { Some(i) => i.to_string(), None => String::new() };
                    if kind == "ban_ip" && !canon.is_empty() && !ip_is_protected(&canon) {
                        // REFUS SUR STORE PLEIN : tracé au ledger (tamper-evident). Un chemin automatique qui
                        // avale un refus laisserait croire à un blocage qui n'existe pas.
                        //
                        // `P10.20-v` — ET UNE ÉCRITURE QUI N'A PAS EU LIEU N'EST PAS UN PLAFOND. La pose
                        // rendait « armé » quoi qu'il arrive : ce tick pouvait publier « 0 abandon » sur un
                        // miroir HTTP inexistant. L'écriture ratée porte son propre genre de registre, donc
                        // elle se filtre, et elle entre dans `abandonnes` — le compte du tick est la seule
                        // grandeur que la surface d'état lit de ce chemin.
                        // `P11.25-a` — la durée EFFECTIVE de ce playbook, la même que porte sa riposte en file.
                        match netban_upsert_sans_raccourcir(&conn, &canon, Some(now() + duree_du_ban), "auto: playbook ban_ip", "playbook", "prod") {
                            PoseDeBan::Arme => {}
                            PoseDeBan::RefuseParLePlafond => {
                                let maillon = ledger_append(&conn, "netban.plafond", &format!("{canon} refusé : store live plein (playbook:{name})"));
                                abandonnes += u32::from(maillon.cause_de_non_inscription().is_some());
                            }
                            PoseDeBan::NonEcrit(cause) => {
                                // `P10.31-u` — l'abandon est compté juste en dessous : le maillon manquant n'en ajoute pas.
                                ledger_append(&conn, "netban.non-arme", &format!("{canon} NON armé (playbook:{name}) : {cause}"))
                                    .laisser_a_l_aveu_de_la_primitive();
                                abandonnes += 1;
                            }
                        }
                    } else if kind == "unban_ip" && !canon.is_empty() {
                        // `P4.7-k` — le compte de la levée est DIT, jamais avalé (et son ÉCHEC aussi).
                        // `P10.20-v` — et l'aveu qui n'est pas ENTRÉ au registre est lui-même un abandon :
                        // sans cela, la seule trace d'une levée ratée pourrait manquer sans que rien ne le dise.
                        let maillon = match netban_remove(&conn, &canon) {
                            Ok(retires) => ledger_append(&conn, "netban.remove", &format!("{canon} retirés={retires} (auto: playbook {name} unban_ip)")),
                            Err(e) => ledger_append(&conn, "netban.remove.echec", &format!("{canon} NON levé (auto: playbook {name} unban_ip) : {e}")),
                        };
                        abandonnes += u32::from(maillon.cause_de_non_inscription().is_some());
                    }
                }
            }
        }
    }
    crate::mesure_environnement::Mesure::Lue(abandonnes)
}
