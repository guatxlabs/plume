//! Réponse / actions (responder) : validation stricte (`action_valid`/`action_valid_ctx`/
//! `action_kind_valid`/`action_kind_destructive`), CRUD/approbation des actions, résolution de
//! commande (`which`/`action_command`), amorçage nft (`ensure_nft_blocklist`) et l'exécuteur root
//! `respond_run`. Extrait de main.rs (refactor split #25 — byte-identique).
use crate::*;

/// UN SEUL NOM RÉPONDAIT À DEUX QUESTIONS, ET LA PROMESSE NE PORTE QUE SUR L'UNE (`P4.7-b`).
///
/// `P4.7-a` a extrait « ceci est une adresse » de `action_valid_ctx` et l'a donnée à
/// `allowlist_stop_service`, sous l'en-tête « UNE SEULE DÉFINITION, DEUX LECTEURS ». CET EN-TÊTE
/// ÉTAIT FAUX DE DEUX FAÇONS, mesurées le 2026-08-28 :
///   * il n'y avait pas UNE définition côté démon mais TROIS — `Slot::target_ok` recopiait les
///     quatre clauses de `ban_ip` mot pour mot, les trois de `stop_service` mot pour mot, et une
///     TROISIÈME version FAUSSE du plancher de PID (`p > 0` là où l'amont exige `p > 300`). Le
///     premier jet de ce lot n'en a supprimé qu'une et a ÉCRIT que les deux autres étaient « plus
///     étroites » : c'était l'inverse. Les trois APPELLENT désormais, il n'y a plus de miroir ;
///   * et surtout la fonction unique répondait à DEUX questions qui n'ont pas la même réponse :
///       (Q1) « ce produit sait-il BANNIR cette cible ? » — une borne de CAPACITÉ (v1 : IPv4, parce
///            que c'est ce que `nft`/`cscli`/`fail2ban` reçoivent par le chemin hôte) ;
///       (Q2) « cette LIGNE est-elle une adresse, c'est-à-dire du contenu de l'AUTRE politique ? »
///            — une CLASSIFICATION, et c'est ELLE SEULE que le lot promet commune avec
///            `collectors/respond.sh` (`is_ip`).
/// Les confondre coûtait exactement ce que `P4.7-a` prétendait fermer : une liste d'épargne écrite en
/// IPv6 hexadécimale pure (`2001:db8::1`, `::1`) ne portait pas de point, n'était donc pas reconnue
/// comme une adresse, et TOMBAIT dans `services.push(...)` — lue comme une liste de NOMS DE SERVICE,
/// sans un mot, pendant que le fichier affirmait à l'exploitant que « les deux lecteurs REFUSENT le
/// contenu de l'autre politique ». Les deux fonctions ci-dessous séparent les deux questions.
///
/// (Q1) LA BORNE D'ENFORCEMENT — CE QUE CE PRODUIT SAIT BANNIR. Corps INCHANGÉ, clause pour clause :
/// c'est un TÉMOIN, pas une intention. Élargir ici enverrait une IPv6 vers `nft add element inet
/// plume blocklist` et vers `collectors/respond.sh`, dont ni les gabarits ni les jeux d'ensembles
/// n'ont été lus ; ce lot ne touche donc PAS à ce qui part vers un pare-feu.
/// LA BORNE EST DITE : elle accepte des chaînes qui ne sont pas des adresses (`.`, `1.2.3.4.5`,
/// `999.999.999.999`, `cafe.beef`) et refuse toute IPv6 sans point. Le geste qui la fermerait existe
/// à 370 lignes d'ici — `netban_validate_ip`, `parse::<IpAddr>()` + canonicalisation — mais il
/// applique `ip_is_protected` et la garde d'engagement INCONDITIONNELLEMENT, là où `action_valid_ctx`
/// ne les applique qu'au BAN (l'unban reste permis) et reçoit `engagement_on` par injection : le
/// déplacer tel quel casserait la garde M2 sur l'unban. Ce n'est donc pas ce lot.
/// `P4.7-h` — LA BORNE SE RESSERRE, ET C'EST LA SEULE CLAUSE AJOUTÉE : LA CIBLE DOIT S'ANALYSER.
/// Les quatre clauses ci-dessous sont INCHANGÉES, mot pour mot ; la cinquième est une CONJONCTION,
/// donc cette borne accepte STRICTEMENT MOINS qu'avant et rien de neuf ne part vers un pare-feu.
/// `P4.7-b` avait GELÉ cette borne parce que l'ÉLARGIR enverrait de l'IPv6 vers des gabarits non lus
/// (`nft` déclare `type ipv4_addr`) ; la raison écrite ne couvre pas le sens RESSERRER.
///
/// CE QUE ÇA FERME, ET ÇA MORD SANS AUCUNE CONFIGURATION. Mesuré : `10.0.0.01`, `010.0.0.1`,
/// `127.000.000.001`, `192.168.001.1` ÉCHOUENT à `parse::<IpAddr>()` (Rust refuse les zéros de tête).
/// La moitié de la protection qui marche PAR DÉFAUT — les plages réservées — commence par analyser :
/// analyse échouée, aucun test de plage ne tournait, l'adresse n'était PAS protégée. Et ces quatre
/// chaînes étaient ACCEPTÉES ici comme cibles de ban. Les deux conditions de la fuite étaient dans la
/// MÊME fonction, à quatre lignes d'écart. DIRECTION : on protège PLUS, et la perte devient COMPTÉE
/// (`run_playbooks` range un refus de FORME dans `abandonnes`, jamais un refus de POLITIQUE).
///
/// L'AUTRE DIRECTION, ÉCRITE : une chaîne que le produit n'analyse pas mais qu'un pare-feu aurait
/// peut-être acceptée (`010.0.0.1` = 8.0.0.1 pour `inet_aton`) cesse d'être bannissable. C'est
/// VOULU : une notation dont deux lecteurs tirent deux adresses différentes ne se bannit pas « au
/// mieux », elle se refuse. Le chiffre d'`abandonnes` du tick BOUGERA, et c'est le sens de la mesure.
///
/// REPRISE 2026-08-29 — DEUX CORRECTIONS MESURÉES, TOUTES DEUX DANS LE SENS « ACCEPTE MOINS ».
///
/// (a) LA CLAUSE AJOUTÉE EXIGE UNE VALEUR IPv4, PAS SEULEMENT UNE VALEUR. `ssrf_norm_ip(s).is_some()`
/// laissait passer la forme IPv4-COMPATIBLE obsolète (`::a.b.c.d`, RFC 4291 §2.5.5.1, dépréciée) et
/// la forme mixte (`2001:db8::192.0.2.1`, qui est DANS le corpus partagé) : hexdigits + un point,
/// elles satisfaisaient les quatre clauses historiques ET s'analysaient. Or `::127.0.0.1` vaut
/// `::7f00:1` — ce n'est PAS la boucle locale, `Ipv6Addr::is_loopback` ne couvre que `::1`, aucun
/// item v4 de la denylist ne peut l'apparier (familles différentes), et `to_ipv4_mapped` ne replie
/// QUE `::ffff:`. Les DEUX conditions de la fuite que cette clé nomme — cible ACCEPTÉE et invisible
/// à la protection — restaient donc ouvertes sur cette écriture-là. La borne exige désormais que la
/// cible dénote une valeur IPv4 : c'est la borne « v1 : IPv4 » écrite depuis toujours au-dessus,
/// enfin tranchée sur la VALEUR au lieu de la présence d'un point. La forme MAPPÉE reste acceptée
/// (elle se replie sur une v4) ; `2001:db8::192.0.2.1` et `::127.0.0.1` ne le sont plus.
///
/// (b) CETTE BORNE NE GARDE PLUS LA LEVÉE — VOIR `cible_de_levee_acceptee` JUSTE EN DESSOUS.
pub(crate) fn cible_de_ban_acceptee(s: &str) -> bool {
    cible_de_levee_acceptee(s) && matches!(ssrf_norm_ip(s), Some(std::net::IpAddr::V4(_)))
}

/// (Q1 bis) LA BORNE DE LA **LEVÉE** — LES QUATRE CLAUSES HISTORIQUES, INCHANGÉES MOT POUR MOT.
///
/// POURQUOI ELLE EXISTE, ET C'EST UNE CORRECTION DE CE LOT (REPRISE 2026-08-29). Le premier jet
/// resserrait `cible_de_ban_acceptee` et laissait `action_valid_ctx` l'appliquer AUX DEUX SENS —
/// `"ban_ip" | "unban_ip"` partagent le même bras. Conséquence MESURÉE sur le chemin de LEVÉE : un
/// ban posé au pare-feu AVANT ce lot sous une notation que la nouvelle borne refuse (`010.0.0.1`
/// zéro-padé d'un collecteur d'appliance, `2001:db8::192.0.2.1`) cessait d'être exprimable — `POST
/// /api/actions` rendait 400, et `respond_run`, qui rejoue `action_valid` sur chaque action réclamée,
/// faisait passer à `blocked` toute action `unban_ip` PENDANTE sur cette cible. Le ban restait posé
/// sur l'hôte et plume n'avait plus aucun moyen de le lever.
///
/// LA DIRECTION D'ERREUR D'UNE SOUPAPE EST « LEVER PLUS », JAMAIS « LEVER MOINS » — le lot
/// l'applique déjà à `netban_delete` (qui efface les DEUX écritures) ; il l'omettait ici, sur le
/// chemin qui parle au PARE-FEU. La levée garde donc exactement la borne d'avant le lot : elle
/// n'accepte rien de neuf (mêmes quatre clauses), et elle ne perd rien de ce qu'elle exprimait.
/// Ce que la levée envoie au pare-feu n'est pas canonicalisé (`platform_command` reçoit `target`
/// brut) : la cible qui a été bannie est celle qui est levée, à l'octet près.
pub(crate) fn cible_de_levee_acceptee(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 45
        && s.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
        && s.contains('.')
}

/// (Q2) LE CLASSIFICATEUR — « CETTE LIGNE EST-ELLE UNE ADRESSE ? », LA SEULE QUESTION QUE LES DEUX
/// LECTEURS SE PROMETTENT EN COMMUN. Il ne décide de RIEN qui parte vers un pare-feu : il sert
/// uniquement à reconnaître qu'un fichier porte l'AUTRE politique, et son seul effet est un REFUS.
///
/// LA DISJONCTION `.` OU `:` N'EST PAS UNE INVENTION — C'EST UN DÉPLACEMENT, PROUVÉ PAR EMPREINTE.
/// Le même charset avec la BONNE disjonction est déjà écrit dans le produit, du côté qui OBSERVE :
/// `extract_src_ip` (`daemon/src/ingest/mod.rs`) emploie `all(hex|'.'|':')` puis `any('.' ou ':')`,
/// sous le commentaire « un IPv6 nu `2001:db8:...` doit rester entier ». Le démon INGÈRE donc des
/// `src_ip` IPv6 avec ce prédicat-ci, et sa moitié qui RÉPOND ne les reconnaissait pas : la
/// divergence n'était pas seulement entre le démon et l'hôte, elle était interne au démon.
///
/// LA BORNE DE LONGUEUR A ÉTÉ RETIRÉE, ET C'EST MESURÉ, PAS ESTHÉTIQUE. `45` est la longueur de
/// `0000:0000:0000:0000:0000:ffff:255.255.255.255` : c'est une borne d'ARGUMENT, elle appartient à
/// (Q1). La garder ici laissait un trou : `dead:beef:cafe:cafe:cafe:cafe:cafe:cafe:cafe:cafe`
/// (49 caractères) est ACCEPTÉ par `is_ip` de `collectors/respond.sh` (mesuré) et aurait été poussé
/// ici comme nom de service — la SEULE ligne du corpus partagé que les DEUX lecteurs auraient
/// acceptée en silence. Sans la borne, tout ce que l'agent lit comme adresse, le démon le refuse.
///
/// CE QU'IL NE PRÉTEND PAS ÊTRE : il n'est ni nécessaire ni suffisant pour « ceci est une adresse
/// valide ». Il est DÉLIBÉRÉMENT plus large que `is_ip` (il reconnaît en plus `::ffff:192.0.2.1`,
/// `cafe.beef`, `1.2.3.4.5`, `.`), et cette largeur va TOUJOURS dans la direction protectrice : elle
/// ne fait que REFUSER davantage de listes, donc autoriser MOINS de `stop_service`. La direction
/// inverse — une ligne d'adresse prise pour un nom de service — est celle qui était ouverte.
/// LIMITE ÉCRITE, INCHANGÉE DEPUIS `P4.7-a` : un nom d'unité systemd composé uniquement de chiffres,
/// de `a`-`f`, de points et de deux-points serait pris pour une adresse et ferait refuser la liste.
/// Aucun suffixe d'unité connu ne le permet (`.service`, `.socket`, `.timer`, `.mount`, `.device`,
/// `.target`, `.slice`, `.scope`, `.path`, `.swap` portent tous une lettre hors de l'alphabet
/// hexadécimal), et le refus va dans la direction protectrice — mais la borne est dite.
pub(crate) fn ressemble_a_une_adresse(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
        && s.chars().any(|c| c == '.' || c == ':')
}

/// (Q1 bis) LES DEUX AUTRES BORNES DE CAPACITÉ, EXTRAITES POUR LA MÊME RAISON QUE `cible_de_ban_acceptee`
/// — ET PARCE QUE LE COMMENTAIRE QUI LES DÉCRIVAIT ÉTAIT FAUX (`P4.7-b`, reprise du 2026-08-28).
/// Le premier jet de ce lot a supprimé UNE copie (`Slot::target_ok(Slot::Ip)`) et laissé les deux
/// autres debout, sous une phrase neuve qui affirmait : « `Slot::Pid`/`Slot::Service` restent des
/// miroirs de charset écrits ici — plus étroits que la validation amont (`p > 0` contre `p > 300`),
/// donc jamais plus permissifs qu'elle. » MESURÉ : c'est l'INVERSE. `p > 0` accepte 1..=300, que
/// `p > 300` REFUSE ; le miroir était donc STRICTEMENT PLUS PERMISSIF que ce qu'il prétendait
/// refléter, exactement sur la propriété qui justifie l'existence de `target_ok` (« re-vérifié ici
/// pour que le rendu soit sûr même appelé isolément »). Et `Slot::Service` n'était pas « plus
/// étroit » non plus : une COPIE VERBATIM des trois clauses de `action_valid_ctx`.
/// Les deux bornes vivent désormais ICI, en un seul exemplaire chacune, et les DEUX lecteurs les
/// APPELLENT. Un miroir ne peut plus dériver parce qu'il n'y a plus de miroir.
/// AUCUN CHEMIN LIVRÉ NE CHANGE DE VERDICT : `respond_run` appelle `action_valid` (l. ~919) AVANT
/// `platform_command` (l. ~944), donc un PID de 1..=300 était déjà refusé en amont. Ce qui change
/// est le rendu appelé ISOLÉMENT — c'est-à-dire précisément le cas que la phrase promettait sûr.
pub(crate) fn cible_de_kill_acceptee(s: &str) -> bool {
    matches!(s.parse::<i64>(), Ok(p) if p > 300)
}

/// (Q1 ter) La borne de `stop_service` : le charset d'un nom d'unité, en UN seul exemplaire.
/// Elle ne dit RIEN de l'allowlist (`allowlist_stop_service`), qui est un second verrou : celle-ci
/// borne la FORME de la cible, celle-là dit quels noms l'exploitant a autorisés.
pub(crate) fn cible_de_stop_service_acceptee(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
}

/// LA FORME QUE CE PRODUIT SAIT PORTER POUR CETTE ACTION — la dispatch par `kind` des trois bornes
/// ci-dessus, c'est-à-dire `Slot::target_ok` vue par le NOM de l'action plutôt que par son slot.
/// ELLE SÉPARE DEUX REFUS QUE `action_valid` REND SOUS UN MÊME `Err`, et cette séparation porte une
/// conséquence mesurable dans `run_playbooks` (`P4.7-d`) :
///   * FORME NON PORTABLE (`false` ici) — le produit ne sait pas exprimer cette cible : une `src_ip`
///     IPv6 que l'ingestion a gardée ENTIÈRE, un PID sous le plancher de sûreté. Une riposte
///     sélectionnée est alors jetée, et c'est une PERTE DE COUVERTURE : elle se compte.
///   * POLITIQUE (`true` ici, et `action_valid` refuse quand même) — IP protégée, engagement actif.
///     C'est délibéré, écrit, et la détection continue : rien n'est perdu, rien ne se compte, sans
///     quoi le bilan du tick deviendrait un compteur d'IP privées.
pub(crate) fn cible_de_forme_portable(kind: &str, target: &str) -> bool {
    match Slot::for_kind(kind) {
        Some(slot) => slot.target_ok(target),
        None => false,
    }
}

/// L'ALLOWLIST DE `stop_service` REJETTE CE QUI N'EST PAS DE SA POLITIQUE (`P4.7-a`).
///
/// LE DÉFAUT, MESURÉ SUR L'ARBRE le 2026-08-27. `/etc/plume/responder.allow` est écrit par les DEUX
/// installateurs et lu par DEUX composants, avec deux significations qui ne se recouvrent pas : ici,
/// des NOMS DE SERVICE autorisés pour `stop_service` ; côté agent (`collectors/respond.sh`), des
/// ADRESSES à NE JAMAIS bannir. Les deux installateurs ne créent le fichier que s'il est ABSENT, si
/// bien que sur une machine à la fois centrale et agent, le second hérite du contenu du premier.
/// De ce côté-ci, la conséquence n'est pas dangereuse — un nom de service ne figure pas dans une
/// liste d'adresses, donc tout `stop_service` était BLOQUÉ — mais elle était MAL DITE : le refus
/// annonçait « ce service n'est pas dans l'allowlist » alors que le fichier ne parlait pas de
/// services du tout. Un exploitant ajoutait alors son service à une liste que ce lecteur-ci n'aurait
/// de toute façon jamais dû lire.
///
/// CE QUE CETTE FONCTION REND :
///   `Ok(services)`  la liste a été lue et ne porte QUE des noms de service (commentaires et lignes
///                   vides écartés — une liste par défaut, telle que l'installateur la pose, est
///                   donc une liste VIDE et non un refus : aucun `stop_service` n'est autorisé, ce
///                   qui est le défaut voulu) ;
///   `Err(cause)`    la liste n'a pas pu être lue, OU elle porte l'autre politique. Les deux sont
///                   des NON-RÉPONSES, elles ne se rendent pas comme « ce service n'y est pas ».
///
/// LE CRITÈRE EST DÉRIVÉ, PAS ÉNUMÉRÉ : une ligne est « de l'autre politique » quand elle porte la
/// FORME d'une ADRESSE au sens de `ressemble_a_une_adresse` — le CLASSIFICATEUR partagé avec
/// `collectors/respond.sh` —, éventuellement habillée d'un préfixe CIDR (`/24`) ou d'un identifiant
/// de zone (`%eth0`), formes qu'un exploitant écrit spontanément dans une liste d'adresses. Aucun nom
/// d'unité systemd n'a cette forme : un suffixe (`.service`, `.socket`, `.timer`, `.mount`…) porte
/// des lettres hors de l'alphabet hexadécimal.
/// `P4.7-b` : le classificateur reconnaît DÉSORMAIS toute la famille IPv6 (`2001:db8::1`, `::1`,
/// `fe80::1`, et les formes zonée/CIDR par la tête). Avant, elles tombaient dans `services.push(...)`
/// SANS un mot — le défaut même que cette fonction existe pour fermer, sur la moitié de la famille
/// des adresses. La borne et les limites du classificateur sont écrites à sa définition.
pub(crate) fn allowlist_stop_service(lecture: std::io::Result<String>) -> Result<Vec<String>, String> {
    let contenu = match lecture {
        Ok(c) => c,
        Err(e) => return Err(format!("lecture impossible ({e}) — aucun arrêt de service n'est autorisé tant que la liste n'est pas lisible")),
    };
    let mut services = Vec::new();
    for ligne in contenu.lines() {
        let l = ligne.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        // La TÊTE de la ligne : ce qui précède un préfixe CIDR (`/24`, `/32`) OU un identifiant de
        // zone (`%eth0`). Les deux sont des habillages qu'un exploitant écrit spontanément AUTOUR
        // d'une adresse dans une liste d'adresses, et aucun nom d'unité systemd n'en porte. Le `%`
        // est ajouté par `P4.7-b` : `fe80::1%eth0` est REFUSÉ par le lecteur d'hôte (mesuré : `is_ip`
        // n'admet pas le `%`, donc `forme_inconnue` -> aucun ban n'est appliqué), et il tombait ici
        // dans `services.push(...)` — les deux lecteurs voyaient la même ligne, un seul se plaignait.
        let tete = l.split('/').next().unwrap_or(l);
        let tete = tete.split('%').next().unwrap_or(tete);
        if ressemble_a_une_adresse(tete) {
            return Err(format!(
                "la ligne « {l} » porte la FORME d'une ADRESSE, pas d'un nom de service : ce fichier porte \
                 la liste des adresses à ne jamais bannir (politique de `collectors/respond.sh`), pas celle \
                 des services autorisés pour `stop_service`. Séparez les deux — posez `PLUME_STOP_SERVICE_ALLOW` \
                 sur un autre chemin"
            ));
        }
        services.push(l.to_string());
    }
    Ok(services)
}

/// Validation stricte d'une action (utilisée à la création ET par le responder root — défense en profondeur).
/// Délègue à `action_valid_ctx` avec le drapeau engagement RÉEL (byte-identique quand off : le drapeau vaut
/// false -> la clause engagement n'est même pas évaluée -> comportement STRICTEMENT identique à aujourd'hui).
pub(crate) fn action_valid(kind: &str, target: &str, db_path: &str) -> Result<(), String> {
    action_valid_ctx_declaree(kind, target, engagement_enabled(), db_path, liste_protegee_declaree())
}
/// Cœur testable de `action_valid` : `engagement_on` explicite (le drapeau global est injecté par l'appelant).
/// `db_path` = tenant acteur -> le guard Arm A ne consulte QUE le scope de CE tenant (isolation multi-tenant).
/// `P4.7-e` — cette forme SUPPOSE la liste protégée déclarée : elle sert aux témoins qui exercent la forme
/// d'une cible et à la validation de forme (`incidents.rs`), jamais à l'enforcement, qui passe par
/// `action_valid` et reçoit le fait réel.
pub(crate) fn action_valid_ctx(kind: &str, target: &str, engagement_on: bool, db_path: &str) -> Result<(), String> {
    action_valid_ctx_declaree(kind, target, engagement_on, db_path, true)
}
/// `P4.7-e` — LA BORNE COMPLÈTE : forme, protection, liste déclarée, engagement. `protection_declaree`
/// est le fait dérivé des leviers (`ledger::liste_protegee_declaree`), injecté par l'appelant pour
/// que la propriété se teste sans toucher l'environnement du processus.
pub(crate) fn action_valid_ctx_declaree(kind: &str, target: &str, engagement_on: bool, db_path: &str, protection_declaree: bool) -> Result<(), String> {
    action_valid_ctx_protection(kind, target, engagement_on, db_path, protection_declaree, crate::ledger::protected_denylist())
}
/// `P4.7-c` — LA BORNE COMPLÈTE AVEC LA PROTECTION INJECTÉE : la forme qu'un témoin exerce en semant une
/// liste d'épargne dans un fichier fabriqué, sans toucher l'environnement du processus ni le cache.
pub(crate) fn action_valid_ctx_protection(
    kind: &str,
    target: &str,
    engagement_on: bool,
    db_path: &str,
    protection_declaree: bool,
    protection: &crate::ledger::DenylistProtegee,
) -> Result<(), String> {
    match kind {
        "ban_ip" | "unban_ip" => {
            // v1 : IPv4. `P4.7-b` — c'est la BORNE D'ENFORCEMENT (Q1), PAS le classificateur d'adresse
            // (Q2) : ce chemin décide de ce qui PART vers `nft`/`cscli`/`fail2ban`, et son verdict est
            // INCHANGÉ, clause pour clause. Élargir ici est un autre lot, qui devra d'abord lire les
            // gabarits d'exécution (`platform_template`, `action_command`) et le versant hôte.
            // REPRISE 2026-08-29 — LE BAN ET LA LEVÉE N'ONT PLUS LA MÊME BORNE, ET C'EST LA SEULE
            // DISSYMÉTRIE ASSUMÉE : le ban se resserre (rien de neuf ne part vers un pare-feu), la
            // levée garde la borne d'avant le lot (une soupape ne doit jamais lever MOINS que ce
            // qui a pu être posé). `unban_ip` reste par ailleurs inoffensif : il ne crée aucun
            // blocage, il en retire.
            let ok = if kind == "ban_ip" { cible_de_ban_acceptee(target) } else { cible_de_levee_acceptee(target) };
            if !ok { return Err("IPv4 invalide".into()); }
            // `P4.7-c` — LA LISTE D'ÉPARGNE DU CENTRAL, NOMMÉE DANS LE REFUS : ses adresses sont aussi dans
            // `reseaux` (le geste suivant les refuserait de toute façon), mais l'exploitant qui a écrit
            // une adresse dans SA liste doit lire que c'est ELLE qui a parlé, et laquelle.
            if kind == "ban_ip" && crate::ledger::ip_est_epargnee_ctx(target, &protection.epargne) {
                return Err(format!("IP ÉPARGNÉE (liste d'épargne du central, {}) — ban refusé", protection.epargne_chemin));
            }
            // M2 : refuse le BAN d'une IP protégée (loopback/privée/opérateur/passerelle). L'unban reste permis
            // (inoffensif : ces IP ne sont jamais bannies -> no-op), on ne bride donc QUE le ban destructif.
            if kind == "ban_ip" && ip_is_protected_ctx(target, &protection.reseaux) {
                return Err("IP protégée (loopback/privée/opérateur) — ban refusé".into());
            }
            // `P4.7-e` — TANT QU'AUCUNE ADRESSE PROTÉGÉE N'EST DÉCLARÉE, AUCUN BAN NE PART. Un défaut vide
            // qui se tait est le pire des deux : le refus nomme les leviers et l'assomption. La levée
            // (`unban_ip`) n'est jamais refusée pour cette raison — une soupape ne se ferme pas.
            if kind == "ban_ip" {
                if let Some(refus) = refus_de_ban_sans_liste_declaree(protection_declaree) { return Err(refus); }
            }
            // ARM A (v75, MODE ENGAGEMENT) : le BAN d'une IP dans le scope d'un engagement ACTIF est REFUSÉ —
            // le daemon suspend SON PROPRE auto-ban (run_playbooks skippe sur action_valid Err), EXACTEMENT comme
            // la protection opérateur. INVARIANT SACRÉ : ceci ne touche QUE l'enforcement (ban) ; run_due_rules
            // continue d'ALERTER et coverage_detections continue de COMPTER (l'attaquant scopé reste DÉTECTÉ,
            // juste pas auto-bloqué -> une exemption compromise est VISIBLE, jamais un angle mort). unban/kill/
            // stop inchangés. Byte-identique quand off : `engagement_on=false` -> clause court-circuitée.
            if kind == "ban_ip" && engagement_on && ip_in_active_engagement(target, db_path) {
                return Err("IP sous engagement autorisé actif — auto-ban suspendu (détection/alerte inchangées)".into());
            }
            Ok(())
        }
        // `P4.7-b` — LA BORNE EST APPELÉE, PAS RECOPIÉE (comme `ban_ip` ci-dessus). Les deux messages
        // distincts survivent : « trop bas » et « invalide » ne disent pas la même chose à l'analyste.
        "kill_pid" => match target.parse::<i64>() {
            Ok(_) if cible_de_kill_acceptee(target) => Ok(()),
            Ok(_) => Err("PID trop bas (refusé par sécurité)".into()),
            Err(_) => Err("PID invalide".into()),
        },
        "stop_service" => {
            if cible_de_stop_service_acceptee(target) { Ok(()) } else { Err("nom de service invalide".into()) }
        }
        _ => Err(format!("action inconnue : {kind}")),
    }
}

/// #1c — valide UNIQUEMENT le `kind` d'une action (ENUM FERMÉ), SANS cible, pour la sauvegarde d'un
/// playbook (garde-fou #3). `action_valid(kind,target)` valide kind+cible à l'EXÉCUTION ; à l'écriture
/// la cible n'existe pas encore (elle sort de la requête au runtime), on ne contrôle donc que le kind.
/// Miroir volontaire de l'enum d'`action_valid` : ban_ip | unban_ip | kill_pid | stop_service. Toute
/// autre valeur -> Err (aucune action custom/script : pas de nouvelle surface d'exécution).
pub(crate) fn action_kind_valid(kind: &str) -> Result<(), String> {
    match kind {
        "ban_ip" | "unban_ip" | "kill_pid" | "stop_service" => Ok(()),
        _ => Err(format!("action inconnue : {kind} (attendu ban_ip/unban_ip/kill_pid/stop_service)")),
    }
}

/// Une action de réponse est DESTRUCTIVE (effet réel sur un hôte : ban réseau, kill de process,
/// stop de service). L'ENUM FERMÉ actuel est INTÉGRALEMENT destructif -> poser un playbook qui en porte une
/// = armement d'une réponse automatique (réservé admin, cf validate_detection_content). Isolé pour évoluer si
/// un jour une action non-destructive (ex : `notify`) rejoint l'ENUM (elle resterait alors ouverte à l'editor).
pub(crate) fn action_kind_destructive(kind: &str) -> bool {
    matches!(kind, "ban_ip" | "unban_ip" | "kill_pid" | "stop_service")
}

/// La ligne de la riposte n'a PAS été écrite — 503, et ni registre ni identifiant. `P10.29-l` (vague BF) : ses
/// parenthèses portent `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`, et non plus le texte du moteur.
pub(crate) const CAUSE_RIPOSTE_NON_MISE_EN_FILE: &str =
    "RIPOSTE NON MISE EN FILE : la ligne n'a pas pu être écrite, donc AUCUNE riposte n'attend \
     d'approbation, le registre n'en porte AUCUNE trace, et aucun identifiant n'est rendu — celui \
     qui était servi ici pouvait désigner une TOUTE AUTRE ligne. Rien n'a été fait. Réessayez.";

pub(crate) async fn action_create(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    let kind = b.str_field("kind").to_string();
    let target = b.trimmed("target");
    // db_path du tenant acteur -> le guard Arm A ne consulte que le scope d'engagement de CE tenant.
    // `P10.20-j` — une saisie écartée est un 400 nommé, plus un deux cents `{error}` qu'un client lisant le
    // statut prenait pour une riposte mise en file ; la phrase de la validation est inchangée.
    if let Err(e) = action_valid(&kind, &target, &req_db_path(&st, &au)) {
        return bad_req(e);
    }
    let dry = b.bool_field("dry_run", true) as i64;
    let alert_id = b.get("alert_id").and_then(|v| v.as_i64());
    let reason = b.str_field("reason");
    // host optionnel : cible explicite (ex : depuis un event de ban qui porte son hôte). Absent/vide ->
    // action NON assignée, réclamée par l'agent du 1er hôte qui poll (cf actions_pending).
    let host = b.get("host").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
    crate::req_conn!(st, au, conn);
    // `P10.20-t` — L'ÉCRITURE N'EST PLUS AVALÉE, ET L'IDENTIFIANT VIENT D'ELLE. L'ancienne forme
    // (`let _ = conn.execute(..)` puis `conn.last_insert_rowid()`) rendait, l'écriture ratée, le
    // dernier identifiant inséré sur CETTE connexion — celui d'une ligne du registre, d'un événement,
    // ou `0` — et la ligne `action.queued` partait quand même : la trace non purgeable attestait une
    // riposte qui n'existait pas, et la console affichait cet identifiant à l'analyste. Un refus
    // nommé remplace les deux, et il est posé AVANT le registre.
    //
    // `P10.29-l` (vague BF) — la cause servie entre parenthèses n'est plus le texte du moteur : la mise en file refusée
    // passe d'abord par `riposte_dont_la_cause_reste_au_journal`, qui écrit ce texte au journal `[actions]` (tenant de
    // l'appelant) et ne laisse dans `NonEcrite` que la phrase fixe `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`. Le bras du refus
    // garde sa forme, celle que lisent les instruments 101 et 102 du harnais console.
    use crate::handlers::mise_en_file_de_riposte::{mettre_une_riposte_en_file, RiposteMiseEnFile};
    let issue = mettre_une_riposte_en_file(&conn, now(), &kind, &target, "pending", dry, alert_id, reason, host);
    let id = match riposte_dont_la_cause_reste_au_journal(issue, &au.tenant) {
        RiposteMiseEnFile::Posee(id) => id,
        RiposteMiseEnFile::NonEcrite(cause) => {
            return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_RIPOSTE_NON_MISE_EN_FILE} ({cause})"))
        }
    };
    // `P10.20-v` — LA RIPOSTE EST EN FILE, ET SI SA TRACE MANQUE LA RÉPONSE LE DIT. Refuser ici
    // serait FAUX — la ligne existe, et un analyste qui rejoue en poserait une SECONDE ; se taire
    // laisserait un geste de riposte hors de la trace non purgeable. L'identifiant reste donc servi,
    // et l'aveu voyage à côté de lui, sous la clé que les autres gestes emploient.
    let maillon = ledger_append(&conn, "action.queued", &format!("{kind} {target} dry={dry}"));
    let mut corps = json!({ "id": id });
    if let Some(cause) = maillon.cause_de_non_inscription() {
        corps[CLE_REGISTRE_SANS_MAILLON] = json!(format!("{CAUSE_GESTE_SANS_TRACE} ({cause})"));
    }
    Json(corps).into_response()
}

/// AVEU : `P10.29-l` (vague BF) — LA MISE EN FILE REFUSÉE LAISSE LE TEXTE DU MOTEUR AU JOURNAL. `NonEcrite` porte le texte
/// rendu par SQLite (message d'un déclencheur, nom de table) ; il part à une ligne `[actions] WARN riposte NON mise en
/// file, aucune ligne écrite (tenant '<tenant>') : "<moteur>"` (`laisser_la_cause_au_journal`), et la variante rendue ne
/// porte plus que `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`. La ligne ne nomme ni la cible, ni l'hôte, ni le compte. `Posee`
/// passe telle quelle.
fn riposte_dont_la_cause_reste_au_journal(
    issue: crate::handlers::mise_en_file_de_riposte::RiposteMiseEnFile,
    tenant: &str,
) -> crate::handlers::mise_en_file_de_riposte::RiposteMiseEnFile {
    use crate::handlers::mise_en_file_de_riposte::RiposteMiseEnFile;
    match issue {
        RiposteMiseEnFile::NonEcrite(moteur) => RiposteMiseEnFile::NonEcrite(
            laisser_la_cause_au_journal("actions", "riposte NON mise en file, aucune ligne écrite", tenant, &moteur).to_string(),
        ),
        posee => posee,
    }
}
// =================================================================================================
// `P11.17-e` — LA FILE DE RIPOSTE DIT CE QU'ELLE SERT, ET CE QU'ELLE NE SERT PAS.
//
// LE DÉFAUT. `GET /api/actions` bornait sa lecture à cent lignes et ne rendait QUE ces lignes : ni
// total, ni indicateur de troncature. La console n'avait donc, pour tout chiffre, que le nombre de
// lignes SERVIES — qu'un lecteur prend pour un total alors qu'il est une fenêtre. C'est la famille
// de défaut que ce dépôt poursuit — un composant qui SAIT son résultat incomplet et le présente
// comme complet — et elle portait ici sur la file des gestes de RIPOSTE, là où une ligne manquante
// se paie. Elle grandit avec le temps : rien ne purge `action` (aucun `DELETE` de production, aucune
// rétention), donc la table ne fait que croître et la fenêtre en couvre une part toujours plus
// petite.
//
// LE REMÈDE, REPRIS DE `/api/query` : un COMPTAGE BORNÉ. `SELECT COUNT(*) FROM (SELECT 1 FROM action
// LIMIT CAP+1)` s'arrête au plafond partagé `PAGINATION_COUNT_CAP` — au-dessous le total est EXACT,
// au-dessus il est plafonné ET `total_capped:true` le DIT, de sorte que la vue écrit « sur tant et
// plus » au lieu d'un chiffre faux présenté comme exact. Même motif, même raison et même plafond que
// le `total` de `handlers/query.rs` et que celui du journal d'intégrité (`handlers/admin_ui.rs`).
//
// CE QUE LA CLÉ DE **CETTE** TABLE PERMET — vérifié plutôt que supposé, parce que la FORME se reprend
// et le SQL, non :
//   * `action.id` est `INTEGER PRIMARY KEY` (migration v4), donc l'alias du `rowid` : la fenêtre
//     `ORDER BY id DESC LIMIT N` est un parcours ARRIÈRE de l'arbre de la clé primaire, O(N), sans
//     tri ni index annexe. `action` ne porte AUCUN autre index.
//   * Aucune ligne n'est SUPPRIMÉE en production (seuls `INSERT` et `UPDATE` touchent cette table) :
//     un `id` n'est donc jamais réutilisé, et l'ordre des `id` est celui des créations.
//   * LE KEYSET `(ts,id)` DE `/api/query` NE SE RECOPIE PAS ICI, et c'est la raison qui compte :
//     `action.ts` n'est pas indexé, et le moteur de réponse insère plusieurs actions dans la MÊME
//     seconde (`run_playbooks`) — un curseur `(ts,id)` ordonnerait donc autrement que la fenêtre
//     servie, en balayant sans index. La clé qui convient ici est `id`, seule et nue.
//   * CE QUI RESTE OUVERT, ÉCRIT PLUTÔT QUE TU : la route ne rend toujours PAS de curseur. Rien ne
//     l'en empêche — `action` ne porte aucune chaîne d'intégrité, contrairement au journal d'audit
//     dont l'ordre EST celui de sa chaîne de hash — mais aucun parcours au-delà de la fenêtre n'est
//     construit à ce jour. Le total est ce qui rend cette limite VISIBLE au lieu de la taire.
// =================================================================================================

/// TAILLE DE LA FENÊTRE servie par `GET /api/actions` — les `ACTIONS_WINDOW` actions les plus récentes.
/// Nommée plutôt qu'écrite dans l'énoncé : la vue la RECOIT, et le test la lit ici au lieu de la recopier.
pub(crate) const ACTIONS_WINDOW: i64 = 100;

/// LE COMPTAGE DE LA FILE — l'énoncé n'est plus écrit ici : il est RENDU par le fabricant partagé
/// (`handlers::liste_bornee`), qui possède la forme `LIMIT plafond + 1`. Ce nom reste parce que le
/// test mesure CE QUI EST ÉMIS et non une copie ; ce qu'il rend n'est plus une copie de rien.
pub(crate) fn actions_total_sql() -> String {
    crate::handlers::liste_bornee::sql_du_comptage_borne("action")
}

/// LE SEUL fabricant de la FENÊTRE servie. Projection et ordre INCHANGÉS par rapport à la version
/// d'origine (`id,ts,kind,target,status,dry_run,reason,result,done_ts,host`, `ORDER BY id DESC`) : ce
/// correctif ajoute un chiffre à côté de la liste, il ne touche pas à la liste.
pub(crate) fn actions_window_sql() -> String {
    format!(
        "SELECT id,ts,kind,target,status,dry_run,reason,result,done_ts,host FROM action ORDER BY id DESC LIMIT {ACTIONS_WINDOW}"
    )
}

/// Fenêtre + total borné de la file de riposte. Fonction PURE sur `&Connection` -> testable sans AppState.
///
/// Rend `{actions, served, window, total, total_capped}` — la forme n'est plus écrite ici : elle vient
/// du fabricant partagé `handlers::liste_bornee` (`P11.22-f`), qui la tenait en quatre exemplaires
/// recopiés. `served` est le nombre de lignes RENDUES et `window` la borne de la route : leur égalité
/// est précisément ce qui dit à la vue que la borne MORD. `total`/`total_capped` valent `null` —
/// jamais `0` — quand le comptage n'a pas pu être lu : « non compté » et « aucune action » sont deux
/// faits différents, et sur cette file l'écart va dans le sens dangereux. ET DEPUIS `P11.22-f` : une
/// lecture de lignes qui ÉCHOUE n'entre plus sous la forme d'un vecteur vide — elle est avouée.
pub(crate) fn actions_page(conn: &Connection) -> Value {
    use crate::handlers::liste_bornee as aveu;
    let lignes = aveu::lire(conn, &actions_window_sql(), |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?, "ts": r.get::<_, i64>(1)?, "kind": r.get::<_, String>(2)?, "target": r.get::<_, String>(3)?,
            "status": r.get::<_, String>(4)?, "dry_run": r.get::<_, i64>(5)? != 0, "reason": r.get::<_, Option<String>>(6)?,
            "result": r.get::<_, Option<String>>(7)?, "done_ts": r.get::<_, Option<i64>>(8)?, "host": r.get::<_, Option<String>>(9)?
        }))
    });
    let total = aveu::TotalBorne::depuis_un_comptage_borne(
        conn.query_row(&actions_total_sql(), [], |r| r.get::<_, i64>(0)),
        PAGINATION_COUNT_CAP,
    );
    aveu::corps("actions", lignes, ACTIONS_WINDOW, total)
}

pub(crate) async fn actions_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    crate::req_conn!(st, au, conn);
    Json(actions_page(&conn))
}

/// Agent (token) : réclame les actions APPROUVÉES à appliquer sur SON hôte (ban/unban uniquement).
/// Réponse = TSV `id<TAB>kind<TAB>target<TAB>dry_run` (1 par ligne) -> parse trivial en shell, sans jq.
/// `P11.25-a` — un agent qui envoie `Accept: application/x-ndjson` reçoit à la place UN OBJET JSON PAR LIGNE,
/// qui porte pour un `ban_ip` la durée effective du ban (`ban_ttl_s`, secondes) : voir `FormeDeLaFileDActions`.
/// Marque chaque action `claimed_ts` (anti double-exécution) ; re-remise auto si pas de résultat sous 5 min.
/// SÉCURITÉ : l'hôte est dérivé du TOKEN (lié à un hôte), pas d'un paramètre -> un agent ne voit/claim
/// QUE les actions de son hôte (anti-IDOR cross-agent). Un token non lié à un hôte est refusé ici.
pub(crate) async fn actions_pending(State(st): State<AppState>, Extension(au): Extension<AuthUser>, entetes: axum::http::HeaderMap) -> Response {
    if au.role != "agent" || au.name.is_empty() {
        return (StatusCode::FORBIDDEN, "token agent lié à un hôte requis").into_response();
    }
    let host = au.name.clone();
    let now_ts = now();
    const STALE: i64 = RECLAMATION_PERIMEE_S; // re-remise si réclamée sans résultat depuis PLUS de `RECLAMATION_PERIMEE_S` (agent planté) — la MÊME fenêtre que le responder local (P4.7-f)
    crate::req_conn!(st, au, conn);
    // host=?1 : actions ciblant CET hôte. host NULL/'' : actions non assignées (créées depuis l'UI sans
    // cible explicite) -> réclamables par n'importe quel agent ; à la réclamation on les ASSIGNE à l'hôte
    // réclamant (cf plus bas) pour que action_result (AND host=?) puisse les clôturer + anti double-claim.
    // Anti-IDOR préservé : un agent ne voit JAMAIS une action ciblant un AUTRE hôte (host=<autre> exclu).
    // `P10.7-f` (rang 1) — LA REMISE D'ACTIONS EST ENTIÈRE OU REFUSÉE. Avant : une préparation ratée
    // rendait `Vec::new()` — donc un TSV VIDE en 200, que l'agent d'alors lisait « rien à faire » avant
    // d'abandonner le tour — et `.map(|m| m.flatten().collect())` avalait une
    // ligne illisible : l'action ne part pas dans ce TSV, et rien ne le dit. Soldé en bloc.
    //
    // POURQUOI UN STATUT NON-200 ET NON UNE LIGNE D'AVEU, MESURÉ SUR LE CONSOMMATEUR. Le seul lecteur de
    // cette route est `collectors/respond.sh`, et la conclusion tient pour ses deux versions. Toutes deux
    // SAUTENT en TSV toute ligne dont le premier champ n'est pas numérique. La version antérieure appelle
    // `curl -sS` sans `--fail` : le corps d'un non-200 passe par ce même filtre et n'en sort aucune action.
    // La version qui applique la durée servie juge le STATUT HTTP (lu par `curl -w`) : tout statut autre que
    // 200 est dit sur sa sortie d'erreur avec sa réponse bornée, et AUCUNE action n'est exécutée ni aucun
    // verdict remis ce tour-ci ; elle demande la forme JSON par ligne (`Accept: application/x-ndjson`) quand
    // elle a de quoi la lire, et y ignore en le disant une ligne illisible. Une « ligne d'aveu » dans un 200
    // n'y serait donc jamais lue comme un refus — au mieux une ligne écartée. Le non-200, lui, n'est jamais
    // pris pour une liste ni exécuté, il
    // sort dans le journal du démon avec son identifiant (`err_json` trace tout 5xx sur stderr), et il
    // laisse l'agent REVENIR au tour suivant : aucune action n'est réclamée ni marquée `claimed_ts`, donc
    // rien n'est perdu ni exécuté à moitié. 503 nomme l'indisponibilité de la lecture, pas une faute de
    // la requête de l'agent.
    // `P10.21-n` — la condition est CELLE de l'UPDATE de réclamation (`CONDITION_DE_RECLAMATION_D_AGENT`),
    // pas une recopie : une seule écriture, la fenêtre comprise.
    //
    // `P11.25-a` — LA LECTURE AVANCE PAR PAGES TANT QU'UNE PAGE PLEINE LAISSE LA REMISE INCOMPLÈTE. Une action
    // retenue sans être réclamée (durée de ban illisible, ou plus réclamable) reste dans la condition : une page
    // unique `ORDER BY id LIMIT 100` occupée par cent retenues masquerait à chaque tour toutes les actions
    // suivantes de l'hôte, `unban_ip` compris. La page suivante est lue (`id` au-delà de la dernière lue) tant
    // que la page lue était pleine et que moins de `PAGE_DE_LA_FILE_D_ACTIONS` actions ont été remises. UN TOUR
    // REMET AU PLUS `PAGE_DE_LA_FILE_D_ACTIONS` ACTIONS, comme avant les pages : chaque page ne réclame que ce
    // qui manque pour l'atteindre (`plafond` de `remettre_au_plus`), le reste attend le tour suivant.
    // Une lecture ou une réclamation ratée APRÈS des actions déjà réclamées arrête la lecture et remet
    // celles-ci : les rendre en 503 les perdrait (réclamées, jamais remises, re-servies seulement après la
    // fenêtre de réclamation). La lecture ratée laisse le texte du moteur au journal ; la réclamation ratée y
    // a déjà sa ligne par action (`remettre_au_plus`).
    const PAGE_DE_LA_FILE_D_ACTIONS: usize = 100;
    let enonce = format!("SELECT id,kind,target,dry_run FROM action WHERE {CONDITION_DE_RECLAMATION_D_AGENT} AND id>?4 ORDER BY id LIMIT {PAGE_DE_LA_FILE_D_ACTIONS}");
    // `P10.21-n` : la réclamation (écrite ou retenue, condition rejouée) est décrite sur `remettre_au_plus`.
    let forme = FormeDeLaFileDActions::demandee(&entetes);
    let mut body = String::new();
    let mut remises = 0usize;
    let mut apres_l_id = i64::MIN;
    loop {
        let lues: rusqlite::Result<Vec<(i64, String, String, bool)>> = conn
            .prepare(&enonce)
            .and_then(|mut s| {
                s.query_map(params![host, now_ts, STALE, apres_l_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)? != 0)))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            });
        let rows: Vec<(i64, String, String, bool)> = match lues {
            Ok(v) => v,
            Err(_) if remises == 0 => {
                return err_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "file d'actions NON LUE : la lecture des actions approuvées de cet hôte a échoué. \
                     AUCUNE action n'est remise ni réclamée ce tour-ci — ce n'est pas une file vide ; réessayer.",
                )
            }
            Err(e) => {
                eprintln!("[actions] page suivante de la file NON LUE ce tour-ci, les actions déjà réclamées sont remises : {e}");
                break;
            }
        };
        let Some(derniere) = rows.last().map(|r| r.0) else { break };
        match remettre_au_plus(&conn, &rows, &host, now_ts, forme, PAGE_DE_LA_FILE_D_ACTIONS - remises) {
            Ok((page, reclamees)) => {
                body.push_str(&page);
                remises += reclamees;
            }
            Err(cause) if remises == 0 => return err_json(StatusCode::SERVICE_UNAVAILABLE, cause),
            Err(_) => break,
        }
        if rows.len() < PAGE_DE_LA_FILE_D_ACTIONS || remises >= PAGE_DE_LA_FILE_D_ACTIONS {
            break;
        }
        apres_l_id = derniere;
    }
    ([(header::CONTENT_TYPE, forme.type_de_contenu())], body).into_response()
}

/// `P11.25-a` — LA FORME DE LA FILE REMISE À UN AGENT. Le TSV à quatre champs reste la forme par défaut, à
/// l'octet : un `respond.sh` déjà déployé lit `id kind target dry` par `read`, et un cinquième champ tomberait
/// dans `dry` (`1<TAB>3600` n'est plus le `1` que teste `[ "${dry:-1}" = "1" ]`) — une riposte SIMULÉE serait
/// appliquée. La durée du ban ne part donc que vers l'agent qui la demande (`Accept: application/x-ndjson`) :
/// un objet JSON par ligne,
/// `{"ban_ttl_s":…,"dry_run":…,"id":…,"kind":…,"target":…}`, où `ban_ttl_s` (entier, secondes) est la durée
/// EFFECTIVE (`duree_de_ban_de_la_riposte`, la même que l'approbation, le miroir et la commande CrowdSec du
/// responder local), présente pour un `ban_ip` seulement. Un démon antérieur ignore l'en-tête et rend le TSV :
/// c'est ce qui dit à l'agent de se replier sur sa propre durée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FormeDeLaFileDActions {
    Tsv,
    JsonParLigne,
}

/// `P11.25-a` — le type de contenu qui demande la forme JSON par ligne.
pub(crate) const TYPE_DE_LA_FILE_JSON_PAR_LIGNE: &str = "application/x-ndjson";

impl FormeDeLaFileDActions {
    /// La forme que demande l'en-tête `Accept` : JSON par ligne s'il nomme `application/x-ndjson` parmi ses types
    /// (casse ignorée) sans le refuser, TSV sinon — en-tête absent compris. Un poids nul (`q=0`, `Q=0.000`) est un
    /// REFUS explicite du type (RFC 9110, 12.4.2) : il ne demande pas cette forme. Les autres paramètres sont ignorés.
    pub(crate) fn demandee(entetes: &axum::http::HeaderMap) -> Self {
        let nomme = entetes.get_all(header::ACCEPT).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).any(|t| {
            let mut morceaux = t.split(';');
            morceaux.next().unwrap_or("").trim().eq_ignore_ascii_case(TYPE_DE_LA_FILE_JSON_PAR_LIGNE)
                && !morceaux.any(Self::poids_nul)
        });
        if nomme { Self::JsonParLigne } else { Self::Tsv }
    }

    /// Un paramètre `q` de valeur nulle (`0`, `0.`, `0.000`) : le type est refusé.
    fn poids_nul(parametre: &str) -> bool {
        let Some((nom, valeur)) = parametre.split_once('=') else { return false };
        nom.trim().eq_ignore_ascii_case("q") && valeur.trim().parse::<f64>().is_ok_and(|q| q <= 0.0)
    }

    pub(crate) fn type_de_contenu(self) -> &'static str {
        match self {
            Self::Tsv => "text/plain; charset=utf-8",
            Self::JsonParLigne => TYPE_DE_LA_FILE_JSON_PAR_LIGNE,
        }
    }

    /// La ligne d'une action réclamée ; `ban_ttl_s` est `Some` pour un `ban_ip`, `None` pour tout autre genre.
    fn ligne(self, id: i64, kind: &str, target: &str, dry: bool, ban_ttl_s: Option<i64>) -> String {
        match self {
            Self::Tsv => format!("{id}\t{kind}\t{target}\t{}\n", if dry { 1 } else { 0 }),
            Self::JsonParLigne => {
                let mut objet = serde_json::Map::new();
                objet.insert("id".into(), json!(id));
                objet.insert("kind".into(), json!(kind));
                objet.insert("target".into(), json!(target));
                objet.insert("dry_run".into(), json!(dry));
                objet.extend(ban_ttl_s.map(|duree| ("ban_ttl_s".to_string(), json!(duree))));
                format!("{}\n", Value::Object(objet))
            }
        }
    }
}

/// `P10.21-n` — LA FENÊTRE DE RÉCLAMATION, ÉCRITE UNE FOIS. Une action est réclamable si personne ne
/// l'a réclamée, ou si sa réclamation date de PLUS de `RECLAMATION_PERIMEE_S` secondes (comparaison
/// stricte : à la borne exacte, la réclamation tient encore). Les deux arguments sont les marqueurs de
/// paramètre de l'énoncé hôte (maintenant, délai), qui diffèrent d'un énoncé à l'autre. Avant : trois
/// écritures de cette clause (SELECT d'`actions_pending`, UPDATE de réclamation, responder local),
/// tenues ensemble par un test d'équivalence et non par construction.
macro_rules! reclamation_libre_ou_perimee {
    ($maintenant:literal, $delai:literal) => {
        concat!("(", $crate::handlers::actions::reclamation_libre!(), " OR ", $maintenant, "-claimed_ts>", $delai, ")")
    };
}
pub(crate) use reclamation_libre_ou_perimee;

/// `P10.21-n` — « PERSONNE NE L'A RÉCLAMÉE », écrit une fois : la moitié libre de la fenêtre, et la
/// seule clause que l'intention du responder local exige (`SQL_INTENTION_DU_RESPONDER_LOCAL`) — une
/// réclamation, même périmée, est une riposte déjà remise, que ce responder n'exécute pas.
macro_rules! reclamation_libre {
    () => {
        "claimed_ts IS NULL"
    };
}
pub(crate) use reclamation_libre;

/// `P10.21-n` — L'INTENTION DU RESPONDER LOCAL, telle qu'il l'écrit dans `action.result` AVANT d'exécuter
/// une riposte (`SQL_INTENTION_DU_RESPONDER_LOCAL`), et que son verdict remplace. Une ligne encore
/// `approved` qui la porte est une exécution COMMENCÉE dont aucun verdict n'a été posé : ni ce responder
/// (`ACTIONS_A_RECLAMER_ICI` la lit, `respond_run` la dit sans la rejouer) ni un agent
/// (`CONDITION_DE_RECLAMATION_D_AGENT`) ne l'exécutent de nouveau ; l'exploitant tranche (annuler la
/// riposte, ou la recréer). Écrite dans des littéraux SQL entre apostrophes : elle n'en contient aucune.
macro_rules! intention_du_responder_local {
    () => {
        "[responder local] EXÉCUTION COMMENCÉE, verdict pas encore posé. Si cette mention reste, son exécution \
         a été interrompue : elle ne sera PAS rejouée, à trancher (annuler la riposte, ou la recréer)."
    };
}

/// `P10.21-n` — LA MÊME RIPOSTE COMMENCÉE, UNE FOIS DITE AU JOURNAL (`SQL_DIRE_UNE_RIPOSTE_COMMENCEE`) : la mention
/// remplace `intention_du_responder_local!` pour que les passages suivants du minuteur (toutes les 20 s) se taisent
/// au lieu de redire la ligne sans fin. Elle reste une exécution commencée pour tous les lecteurs : ni ce responder
/// ni un agent ne l'exécutent. Sans apostrophe, comme la mention d'intention.
macro_rules! intention_du_responder_local_dite {
    () => {
        "[responder local] EXÉCUTION COMMENCÉE, verdict jamais posé, dite au journal du responder : elle ne sera PAS \
         rejouée, à trancher (annuler la riposte, ou la recréer)."
    };
}

/// `P10.21-n` — UNE RIPOSTE RÉCLAMÉE PAR UN AGENT, RÉCLAMATION PÉRIMÉE, UNE FOIS DITE PAR LE RESPONDER LOCAL
/// (`SQL_DIRE_UNE_RIPOSTE_RECLAMEE`) : les passages suivants se taisent. L'agent peut toujours la réclamer
/// (`CONDITION_DE_RECLAMATION_D_AGENT` ne lit pas cette mention), et son verdict la remplace. Dite une fois par
/// LIGNE, pas une fois par réclamation : un agent qui la réclame de nouveau et dont le verdict ne vient pas
/// davantage n'est pas redit. Sans apostrophe.
macro_rules! reclamation_d_agent_perimee_dite {
    () => {
        "[responder local] réclamée par un agent, verdict pas venu dans le délai de réclamation, dite au journal du \
         responder : PAS exécutée par le responder local, elle reste réclamable par l agent."
    };
}

/// `P10.21-n` — LA CONDITION DE RÉCLAMATION D'UN AGENT, la seule écriture : le SELECT d'`actions_pending`
/// en dérive, l'UPDATE de réclamation et sa relecture la rejouent (`?1` = hôte du jeton, `?2` =
/// maintenant, `?3` = délai de péremption, `?4` = identifiant de l'action pour l'UPDATE). Une riposte
/// dont l'exécution a été commencée par le responder local (`intention_du_responder_local!`) n'est
/// jamais remise à un agent, même une fois la fenêtre passée et une fois dite (`intention_du_responder_local_dite!`) :
/// sur un hôte à la fois central et agent, elle serait exécutée une seconde fois.
pub(crate) const CONDITION_DE_RECLAMATION_D_AGENT: &str = concat!(
    "(host=?1 OR host IS NULL OR host='') AND status='approved' AND kind IN ('ban_ip','unban_ip') AND result IS NOT '",
    intention_du_responder_local!(),
    "' AND result IS NOT '",
    intention_du_responder_local_dite!(),
    "' AND ",
    reclamation_libre_ou_perimee!("?2", "?3")
);

/// Réclame, une à une, les actions LUES par `actions_pending` et rend le corps de celles qui sont
/// réclamées, sous la `forme` demandée par l'agent (TSV, ou JSON par ligne) ; `Err` porte la cause du 503 quand des actions lues ont été retenues sur anomalie et
/// qu'aucune n'a été réclamée. Pure sur `&Connection` : le témoin y entrelace une seconde connexion.
///
/// `P10.21-n` (volet démon) — UNE ACTION N'EST REMISE QUE SI SA RÉCLAMATION EST ÉCRITE. Avant :
/// `let _ = conn.execute(UPDATE … claimed_ts …)` puis la ligne partait dans le TSV quoi qu'il arrive.
/// Une écriture refusée (base en lecture seule, verrou, déclencheur) remettait l'action SANS la
/// réclamer : `claimed_ts` restait NULL, donc l'action était re-servie à CHAQUE tour (le filtre
/// `claimed_ts IS NULL`) et restait prenable par le responder local (`ACTIONS_A_RECLAMER_ICI`) — la
/// double exécution que `P4.7-f` ferme — et une action non assignée gardait `host` NULL, que
/// `action_result` (`AND host=?5`) ne peut jamais clore : ban rejoué sans fin. Seul `Ok(1)` remet la
/// ligne ; `Err` ou `Ok(0)` la RETIENT ce tour-ci, avec une ligne de journal qui porte l'identifiant et
/// la cause (jamais la cible).
///
/// `P10.21-n` (reste) — L'UPDATE REJOUE LA CONDITION DE LA LECTURE. Avant : `WHERE id=?1` seul. Entre le
/// SELECT et l'UPDATE, une autre connexion (annulation par un analyste, responder local, autre agent
/// sur une action non assignée) pouvait annuler, clore ou réclamer l'action : l'UPDATE la réclamait
/// quand même (`Ok(1)`), l'ATTRIBUAIT à cet hôte par-dessus la réclamation de l'autre, et elle partait
/// dans le TSV — ban ou levée exécutés deux fois, ou une riposte annulée exécutée. DÉCISION (par défaut,
/// la plus sûre) : toutes les clauses du SELECT sont rejouées ; 0 ligne touchée parce que la condition
/// ne tient plus = l'action n'est PAS remise, comme si elle n'avait pas été lue (rien à réclamer pour
/// l'agent, aucun registre écrit). Pour séparer ce zéro d'une écriture SANS EFFET (déclencheur
/// `RAISE(IGNORE)`), la condition est RELUE sur ce seul chemin : encore vraie, ou relecture ratée, c'est
/// une anomalie qui compte pour le 503 — une erreur du moteur n'est jamais rendue comme « rien à réclamer ».
///
/// `P11.25-a` — LA DURÉE D'UN BAN EST LUE AVANT SA RÉCLAMATION. Lecture et réclamation ne sont pas une même
/// écriture (deux énoncés, sans transaction) : la durée (`duree_de_ban_de_la_riposte`) est lue d'abord, et une
/// durée illisible (colonne `ban_ttl_s` d'un autre type, ou hors borne) RETIENT l'action — ni
/// réclamée, ni remise, laissée `approved` — avec une ligne de journal `[actions] action <id> NON REMISE ce
/// tour-ci : ` suivie de la cause entière (`cause_duree_de_ban_non_lue`, la phrase du responder local), dans les
/// deux formes : rien n'est appliqué avec une durée devinée, pas même par un agent qui ne lit pas la durée. Ce
/// n'est pas une anomalie de réclamation (pas de 503) : les autres actions de la page sont remises, la page
/// suivante est lue si celle-ci était pleine (`actions_pending`), et la colonne corrigée libère l'action au tour
/// suivant. Une action réclamée part donc toujours avec la durée lue pour elle.
///
/// `P11.25-a` — `plafond` : au plus autant de réclamations ; les lignes suivantes ne sont ni lues pour leur
/// durée, ni réclamées, ni remises (le tour suivant les relit). `Ok` porte le corps et le nombre d'actions
/// réclamées.
pub(crate) fn remettre_au_plus(
    conn: &Connection,
    rows: &[(i64, String, String, bool)],
    host: &str,
    now_ts: i64,
    forme: FormeDeLaFileDActions,
    plafond: usize,
) -> Result<(String, usize), &'static str> {
    let reclamer = format!("UPDATE action SET claimed_ts=?2, host=?1 WHERE id=?4 AND {CONDITION_DE_RECLAMATION_D_AGENT}");
    let relire = format!("SELECT EXISTS(SELECT 1 FROM action WHERE id=?4 AND {CONDITION_DE_RECLAMATION_D_AGENT})");
    let mut body = String::new();
    let mut reclamees = 0usize;
    let mut retenues_sur_anomalie = 0usize;
    for (id, kind, target, dry) in rows {
        if reclamees >= plafond {
            break;
        }
        let ban_ttl_s = if kind == "ban_ip" {
            match duree_de_ban_de_la_riposte(conn, *id) {
                Ok(duree) => Some(duree),
                Err(e) => {
                    // L'identifiant de l'action, jamais la cible.
                    eprintln!("[actions] action {id} NON REMISE ce tour-ci : {}", cause_duree_de_ban_non_lue(&e));
                    continue;
                }
            }
        } else {
            None
        };
        let ligne = forme.ligne(*id, kind, target, *dry, ban_ttl_s);
        // assigne l'action à l'hôte réclamant (no-op si déjà ciblée sur lui) -> action_result peut clôturer
        match conn.execute(&reclamer, params![host, now_ts, RECLAMATION_PERIMEE_S, id]) {
            Ok(1) => {
                reclamees += 1;
                body.push_str(&ligne);
            }
            Ok(n) => match conn.query_row(&relire, params![host, now_ts, RECLAMATION_PERIMEE_S, id], |r| r.get::<_, bool>(0)) {
                Ok(false) => eprintln!(
                    "[actions] action {id} NON REMISE ce tour-ci : plus réclamable par cet hôte (annulée, close, réclamée ou réattribuée entre la lecture et la réclamation)"
                ),
                Ok(true) => {
                    retenues_sur_anomalie += 1;
                    eprintln!("[actions] action {id} NON REMISE ce tour-ci : réclamation sans effet ({n} ligne touchée)");
                }
                Err(e) => {
                    retenues_sur_anomalie += 1;
                    eprintln!("[actions] action {id} NON REMISE ce tour-ci : réclamation sans effet ({n} ligne touchée), condition non relue ({e})");
                }
            },
            Err(e) => {
                retenues_sur_anomalie += 1;
                eprintln!("[actions] action {id} NON REMISE ce tour-ci : réclamation non écrite ({e})");
            }
        }
    }
    if reclamees == 0 && retenues_sur_anomalie > 0 {
        return Err(CAUSE_REMISE_D_ACTIONS_NON_RECLAMEE);
    }
    Ok((body, reclamees))
}

/// `remettre_au_plus` sans plafond, corps seul : la forme que les témoins de la réclamation appellent.
#[cfg(test)]
pub(crate) fn remettre_les_actions_lues(
    conn: &Connection,
    rows: &[(i64, String, String, bool)],
    host: &str,
    now_ts: i64,
    forme: FormeDeLaFileDActions,
) -> Result<String, &'static str> {
    remettre_au_plus(conn, rows, host, now_ts, forme, usize::MAX).map(|(body, _)| body)
}

/// `P10.21-n` (volet démon) — des actions approuvées ont été LUES, mais aucune réclamation n'a pu être
/// écrite : rien n'est remis, parce qu'une action remise sans être réclamée serait re-servie à chaque
/// tour et prenable par le responder local. Ce n'est pas une file vide. Une seule ligne, qui ne commence
/// pas par un chiffre : le filtre de l'agent ne peut en tirer aucune action.
pub(crate) const CAUSE_REMISE_D_ACTIONS_NON_RECLAMEE: &str =
    "file d'actions NON RÉCLAMÉE : des actions approuvées de cet hôte ont été lues, mais leur réclamation \
     n'a pas pu être écrite. AUCUNE action n'est remise ce tour-ci — ce n'est pas une file vide ; réessayer.";

/// Agent (token) : remonte le résultat d'une action appliquée chez lui -> clôt l'action + journalise.
/// Idempotent (n'agit que sur une action encore 'approved'). status: done | failed | dryrun.
/// SÉCURITÉ : ne clôt QUE les actions de l'hôte LIÉ au token (`AND host=?`) -> un agent ne peut pas
/// clôturer/injecter le résultat d'une action d'un autre hôte. `result` borné + nettoyé (anti-injection log).
/// `P10.20-w` — LE VERDICT DE L'AGENT N'A PAS PU ÊTRE ÉCRIT : 503 nommé, et le registre n'atteste rien.
/// Distinct du zéro d'absence (`ok: false`, 200) : là, la base a répondu et AUCUNE ligne ne correspondait
/// — riposte déjà close, ou ciblée sur un autre hôte. Ici, la base n'a rien pris, et la riposte reste
/// OUVERTE : l'agent doit revenir, alors que `ok: false` lui dit de passer à la suivante.
///
/// `P10.29-l` (vague BE) — les parenthèses de ce 503 (et de `CAUSE_RIPOSTE_NON_LUE`,
/// `CAUSE_APPROBATION_NON_ENREGISTREE`, `CAUSE_ANNULATION_NON_ENREGISTREE`) portaient le texte du moteur SQLite ;
/// elles portent désormais `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`, le texte part au journal (`laisser_la_cause_au_journal`).
pub(crate) const CAUSE_RESULTAT_NON_ENREGISTRE: &str =
    "RÉSULTAT NON ENREGISTRÉ : le verdict remonté par l'agent n'a pas pu être écrit, donc la riposte \
     reste OUVERTE — ni statut, ni horodatage de clôture, et le registre n'en porte AUCUNE trace. Ce \
     n'est PAS « cette riposte était déjà close, ou ciblée sur un autre hôte » : rien n'a été fait. \
     Réessayez.";

/// `P10.29-l` (vague BE) — CE QUE LES PARENTHÈSES D'UN REFUS SERVENT À LA PLACE DU TEXTE DU MOTEUR. Le texte rendu par
/// SQLite (nom de table, de colonne, message d'un déclencheur, type d'une valeur illisible) ne part plus au client.
pub(crate) const CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL: &str = "la cause rendue par la base est au journal du démon";

/// AVEU : `P10.29-l` (vague BE) — la cause d'un refus dont le texte du moteur est resté au journal. Son affichage est
/// la phrase fixe `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`, jamais le texte du moteur.
pub(crate) struct CauseLaisseeAuJournal;

impl std::fmt::Display for CauseLaisseeAuJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL)
    }
}

/// AVEU : `P10.29-l` (vague BE) — ÉCRIT LE TEXTE DU MOTEUR À UNE LIGNE `[<journal>] WARN <geste> (tenant '<tenant>') :
/// "<moteur>"` et rend la cause à servir à sa place. Le texte est rendu par `{:?}` (une seule ligne : retour à la ligne,
/// retour chariot et guillemet échappés). Le geste nomme la riposte par son numéro, jamais par sa cible, son hôte
/// ni un compte ; le tenant est celui de l'appelant. Les sites gardent leur forme `Err(e) => … format!("{CAUSE_X}
/// ({e})")`, celle que lisent les instruments 101 et 103 du harnais console et `check_enforcer_lists_fail_closed.py` :
/// `e` y est cette cause, plus l'erreur du moteur.
pub(crate) fn laisser_la_cause_au_journal(journal: &str, geste: &str, tenant: &str, moteur: &dyn std::fmt::Display) -> CauseLaisseeAuJournal {
    eprintln!("[{journal}] WARN {geste} (tenant '{tenant}') : {:?}", moteur.to_string());
    CauseLaisseeAuJournal
}

pub(crate) async fn action_result(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Json(b): Json<Value>) -> Response {
    if au.role != "agent" || au.name.is_empty() {
        return Json(json!({ "ok": false, "error": "token agent lié à un hôte requis" })).into_response();
    }
    let host = au.name.clone();
    let id = b.i64_field("id", 0);
    let status = match b.str_field("status") {
        "done" => "done",
        "dryrun" => "dryrun",
        _ => "failed",
    };
    // borne + retire les caractères de contrôle (le résultat finit dans le ledger -> anti log-injection)
    let result: String = b
        .get("result")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect();
    if id == 0 {
        return Json(json!({ "ok": false, "error": "id requis" })).into_response();
    }
    crate::req_conn!(st, au, conn);
    // `P10.20-w` — LES DEUX ZÉROS SONT SÉPARÉS. `unwrap_or(0)` les confondait : « la base n'a pas pris
    // l'écriture » et « aucune ligne ne correspondait » sortaient tous deux en `{"ok": false}` sous un
    // 200, et l'agent — qui ne relit rien — passait à la riposte suivante en laissant celle-ci ouverte
    // sans que personne ne sache pourquoi. Le chemin nominal est INCHANGÉ (une ligne écrite -> registre
    // puis `ok: true` ; aucune ligne -> `ok: false`), seule l'écriture RATÉE change de sortie.
    let n = match conn.execute(
        "UPDATE action SET status=?2, result=?3, done_ts=?4 WHERE id=?1 AND status='approved' AND host=?5",
        params![id, status, result, now(), host],
    ).map_err(|e| laisser_la_cause_au_journal("actions", &format!("verdict de l'agent NON écrit, riposte #{id} restée ouverte"), &au.tenant, &e)) {
        Ok(n) => n,
        Err(e) => return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_RESULTAT_NON_ENREGISTRE} ({e})")),
    };
    // `P10.31-u` — LE MAILLON DU VERDICT D'AGENT EST LU. Le verdict est écrit : un maillon manquant ne
    // l'annule pas (l'agent ne rejouerait que la remise, et la riposte est close). Il se dit au journal
    // (identifiant de l'action, jamais l'hôte ni la cible) et à côté de `ok: true`, que l'agent lit seul.
    if n > 0 {
        let maillon = ledger_append(&conn, "action.remote", &format!("#{id}@{host} -> {status} : {result}"));
        if let Some(cause) = maillon.cause_de_non_inscription() {
            eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("actions", &format!("action {id} : verdict `{status}` de l'agent écrit"), "action.remote", cause));
            let mut corps = json!({ "ok": true });
            corps[CLE_REGISTRE_SANS_MAILLON] = json!(format!("{CAUSE_GESTE_SANS_TRACE} ({cause})"));
            return Json(corps).into_response();
        }
    }
    Json(json!({ "ok": n > 0 })).into_response()
}
// =================================================================================================
// `P10.20-q` — UNE RIPOSTE QU'ON N'A PAS PU RELIRE N'EST PAS APPROUVÉE (2026-09-16).
//
// CE QUI ÉTAIT MESURÉ AVANT TOUT CORRECTIF, SUR CE SITE. `action_approve` écrivait le statut
// `approved`, posait la ligne de registre `action.approved`, PUIS relisait `(kind, target, dry_run)`
// par `if let Ok(..) = query_row(` — une forme SANS branche d'échec, donc muette par construction :
// il n'y a aucun endroit où écrire ce qui n'a pas eu lieu. Sur une lecture ratée (cache de schéma de
// pool périmé, `target` corrompu, table hors d'atteinte), le `if let` ne prenait pas, le miroir
// `net_ban` n'était pas armé, et la route rendait 204. L'analyste lisait « approuvée » sur une
// riposte que rien n'avait armée.
//
// CE QUE L'ÉNONCÉ DE LA CLÉ AVAIT DE FAUX, ET L'ERREUR VA DANS LE MAUVAIS SENS. Il écrit que « le
// registre ne reçoit AUCUNE ligne ». Le registre reçoit `action.approved id=N`, écrite DEUX LIGNES
// AVANT la lecture, donc toujours. Ce qu'il ne reçoit pas, c'est la seule ligne qui aurait dit que
// l'armement n'a pas eu lieu. La trace non purgeable ATTESTE donc l'approbation d'une riposte
// inerte : ce n'est pas un silence qu'on pourrait interroger, c'est une affirmation qui recouvre.
//
// ET UNE SECONDE ÉCRITURE ÉTAIT AVALÉE AU MÊME ENDROIT : `let _ = conn.execute("UPDATE action SET
// status='approved' …")`. Table `action` hors d'atteinte et table `ledger` intacte — l'état ne
// change pas, et la ligne de registre affirme quand même l'approbation. Les deux voies sont jouées
// par le témoin (`daemon/src/tests/riposte_non_relue_n_est_pas_approuvee.rs`).
//
// LE GESTE : LA LECTURE D'ABORD, ET AVANT TOUTE ÉCRITURE. La relecture de la riposte remonte en tête
// de fonction et se rend en `Result<Option<..>>` (`optional()`) : `Ok(Some(..))` est la riposte lue,
// `Ok(None)` est une absence ÉTABLIE (404), `Err(..)` est une lecture NON FAITE et REFUSE par un 503
// nommé — aucune écriture, ni statut ni registre. 503 et non 404 : ce n'est pas une absence, c'est
// une panne, et un refus réessayable ne s'apprend pas comme une riposte qui n'existe pas. L'écriture
// du statut, elle, cesse d'être avalée : son échec refuse AVANT la ligne de registre, pour que le
// registre n'atteste jamais une approbation que la base n'a pas prise.
//
// CE QUE ÇA CHANGE POUR LE CHEMIN NOMINAL : rien, sauf une lecture de plus par approbation (geste
// d'analyste, admin-only). ELLE EST INCONDITIONNELLE, ET C'EST VOULU : la faire dépendre de
// `PLUME_NETBAN_FROM_ACTIONS` laisserait un drapeau de déploiement décider si une lecture ratée est
// VUE. L'ARMEMENT, lui, reste opt-in comme avant.
//
// CE QUE LE LOT NE TIENT PAS ICI, ET C'EST MESURÉ : approuver une riposte déjà tranchée
// (`cancelled`, `done`…) reste un 204 muet qui pose quand même `action.approved` — c'est le
// comportement d'avant ce lot, il n'est pas la lecture ratée que cette clé nomme, et le refermer
// changerait la sémantique d'idempotence de la route.
// =================================================================================================

/// La lecture de la riposte à approuver n'a PAS eu lieu — 503, et rien n'a été écrit.
pub(crate) const CAUSE_RIPOSTE_NON_LUE: &str =
    "RIPOSTE NON LUE : l'action à approuver n'a pas pu être relue, donc RIEN n'a été approuvé et \
     RIEN n'a été armé — ni statut, ni ligne de registre. Ce n'est PAS « cette riposte n'existe \
     pas » ni « elle est déjà tranchée » : la riposte reste en attente, telle quelle. Réessayez.";

/// L'écriture du statut d'approbation n'a PAS eu lieu — 503, et le registre n'atteste rien.
pub(crate) const CAUSE_APPROBATION_NON_ENREGISTREE: &str =
    "APPROBATION NON ENREGISTRÉE : le statut de la riposte n'a pas pu être écrit, donc rien n'a été \
     armé et le registre ne porte AUCUNE approbation pour ce geste. La riposte reste en attente. \
     Réessayez.";

/// L'identifiant ne désigne aucune riposte — absence ÉTABLIE (404), distincte de la lecture ratée.
pub(crate) const CAUSE_RIPOSTE_INTROUVABLE: &str =
    "riposte introuvable : aucune action ne porte cet identifiant — rien n'a été écrit.";

/// `P10.20-v` — le registre n'a pas pris la ligne d'approbation : 503, et RIEN n'est armé.
pub(crate) const CAUSE_APPROBATION_SANS_TRACE: &str =
    "APPROBATION SANS TRACE : le statut de la riposte est écrit, mais le registre tamper-evident n'a \
     pas pris la ligne qui dit QUI l'a approuvée — rien n'a donc été armé. Approuver de nouveau cette \
     riposte ne la réécrit pas : le geste réinscrit la trace puis arme. Réessayez.";

/// `P10.20-v` — la ligne du ban n'a pas pu être écrite : 503, et aucun blocage n'existe. `P10.29-l` (vague BF) : sur
/// l'approbation comme sur `netban_add`, ses parenthèses portent `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`, et non plus le texte du
/// moteur ; le registre (`netban.non-arme`, lu par l'administrateur) garde ce texte.
pub(crate) const CAUSE_BAN_NON_ARME: &str =
    "BAN NON ARMÉ : la ligne du blocage HTTP n'a pas pu être écrite, donc AUCUNE adresse n'est \
     bloquée et le store n'en porte aucune trace. Ce n'est PAS « le store est plein » : rien n'a été \
     fait. Réessayez.";

/// `P10.20-w` — le verdict d'exécution du responder n'a PAS pu être écrit : l'action reste ouverte.
pub(crate) const CAUSE_VERDICT_NON_ECRIT: &str =
    "VERDICT NON ÉCRIT : la clôture de l'action n'a pas pu être écrite. L'effet système a bien eu \
     lieu, mais la file la porte TOUJOURS comme approuvée et aucun miroir de blocage n'a été \
     synchronisé sur ce tour. Ce n'est PAS « un verdict plus informé était déjà posé » : personne \
     n'a tranché, la base n'a rien pris.";

pub(crate) async fn action_approve(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    use rusqlite::OptionalExtension as _;
    crate::req_conn!(st, au, conn);
    // `P10.20-q` — LA RIPOSTE EST RELUE D'ABORD. Le statut COURANT est lu avec le reste : il remplace
    // la clause `AND status='approved'` que l'ancienne relecture posait APRÈS l'écriture, et c'est lui
    // qui dit si l'armement a lieu (ci-dessous).
    let (kind, target, dry, statut_lu) = match conn
        .query_row(
            "SELECT kind, target, dry_run, COALESCE(status,'') FROM action WHERE id=?1",
            params![id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? != 0,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|e| laisser_la_cause_au_journal("actions", &format!("riposte #{id} NON relue, rien n'est approuvé"), &au.tenant, &e))
    {
        Ok(Some(lue)) => lue,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, CAUSE_RIPOSTE_INTROUVABLE),
        Err(e) => return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_RIPOSTE_NON_LUE} ({e})")),
    };
    // L'ÉCRITURE DU STATUT N'EST PLUS AVALÉE : un échec refuse AVANT la ligne de registre.
    let approuvee_ici = match conn
        .execute("UPDATE action SET status='approved' WHERE id=?1 AND status='pending'", params![id])
        .map_err(|e| laisser_la_cause_au_journal("actions", &format!("approbation de la riposte #{id} NON écrite"), &au.tenant, &e))
    {
        Ok(n) => n == 1,
        Err(e) => return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_APPROBATION_NON_ENREGISTREE} ({e})")),
    };
    // `P10.20-v` — LE MAILLON DU REGISTRE EST RENDU, ET IL PRÉCÈDE L'ARMEMENT. La trace non
    // purgeable de QUI a approuvé est la pièce sur laquelle tout ce qui suit s'appuie : armer un
    // blocage que le registre n'atteste pas, c'est poser un fait sans sa trace — la famille même de
    // `P10.20-q`. Le statut, lui, est déjà écrit : la route le DIT au lieu de rendre un deux cent
    // quatre muet, et le geste est rejouable — une seconde approbation ne réécrit rien, réinscrit le
    // maillon, puis arme.
    let maillon = ledger_append(&conn, "action.approved", &format!("id={id}"));
    if let Some(cause) = maillon.cause_de_non_inscription() {
        return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_APPROBATION_SANS_TRACE} ({cause})"));
    }
    // BAN NATIF PLUME (chantier ② Phase 1) : l'approbation d'un `ban_ip` NON dry-run ARME AUSSI le blocage HTTP
    // in-process (`net_ban`) -> plume s'auto-enforce pour l'IP réelle, EN PLUS de la décision CrowdSec/nft de
    // l'hôte (exécutée ensuite par le responder/agent). `unban_ip` retire le blocage. Additif : n'altère NI le
    // pipeline responder/agent existant NI le mode 0 (aucune action ban_ip -> aucun net_ban). TTL = celui de la
    // riposte (`duree_de_ban_de_la_riposte` : sa durée de playbook, sinon 4 h), le même que CrowdSec ; réversible via unban / DELETE /api/netban. Garde protected-IP redondante (déjà refusée à la
    // création par action_valid) mais défensive.
    //
    // `P10.20-q` — LA CONDITION D'ARMEMENT EST CELLE D'AVANT, DÉRIVÉE DE CE QUI A ÉTÉ LU PLUTÔT QUE
    // D'UNE SECONDE LECTURE : l'ancienne relisait `WHERE id=?1 AND status='approved'`, donc elle
    // armait quand ce geste venait d'approuver, et quand la riposte était DÉJÀ approuvée. C'est
    // exactement ce que dit `approuvee_ici || statut_lu == "approved"`. La différence est une course
    // d'un autre PROCESSUS entre la lecture et l'écriture (la connexion d'écriture est tenue pendant
    // tout ce corps, donc aucune route de ce démon ne s'y glisse) : l'ancienne forme aurait armé une
    // riposte approuvée entre-temps, celle-ci s'en abstient — le côté qui n'arme pas sur ce qu'on n'a
    // pas lu.
    if netban_from_actions_enabled() && (approuvee_ici || statut_lu == "approved") {
        // REPRISE 2026-08-29 — LE `kind` EST REGARDÉ AVANT DE CANONICALISER. La
        // canonicalisation était évaluée pour TOUTE action : approuver un `kill_pid 4242` ou un
        // `stop_service nginx.service` écrivait une ligne `netban.forme` disant d'un PID ou d'un
        // nom de service qu'il est une « forme non analysable — aucun miroir HTTP ». C'était
        // FAUX (un PID n'a jamais eu de miroir HTTP) et cela noyait le SEUL signal que ce lot
        // introduit : sur une flotte qui répond surtout par kill/stop, la ligne qui compte — une
        // riposte `ban_ip` PERDUE — se perdait dans le bruit de routine. Le miroir `net_ban` ne
        // concerne que les deux actions d'adresse ; rien d'autre n'a à être canonicalisé ici.
        if kind != "ban_ip" && kind != "unban_ip" { return StatusCode::NO_CONTENT.into_response(); }
        // `P4.7-j` — UNE SEULE FORME CANONIQUE. `parse + to_string` NE REPLIE PAS la forme mappée
        // (mesuré : `::ffff:cb00:7107` en ressort `::ffff:203.0.113.7`) : il CONVERGEAIT les
        // écritures exotiques VERS celle qui traversait la protection. `ssrf_norm_ip` replie.
        // SAUT FRANC sur l'inanalysable : le repli `unwrap_or_else(raw)` clé le store `net_ban`
        // sur une chaîne que `real_client_ip` ne produira jamais — un ban qui ne bloque personne.
        // `P10.31-u` — les trois maillons du miroir sont lus : un maillon manquant se dit au journal
        // (identifiant de l'action, jamais la cible) ; l'approbation et la réponse restent celles d'avant.
        let canon = match ssrf_norm_ip(target.trim()) { Some(i) => i.to_string(), None => {
            let maillon = ledger_append(&conn, "netban.forme", &format!("{target} : forme non analysable — aucun miroir HTTP ({kind}, action {id})"));
            if let Some(cause) = maillon.cause_de_non_inscription() {
                eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("actions", &format!("action {id} approuvée : cible inanalysable, aucun miroir HTTP"), "netban.forme", cause));
            }
            return StatusCode::NO_CONTENT.into_response();
        } };
        if kind == "ban_ip" && !dry && !ip_is_protected(&canon) {
            // REFUS SUR STORE PLEIN (`NETBAN_CACHE_CAP`) : tracé au ledger. L'action reste approuvée —
            // l'enforcement réseau délégué (CrowdSec/fail2ban/nft) n'est pas concerné par ce plafond,
            // qui ne borne que la banlist HTTP in-process.
            //
            // `P10.20-v` — L'ÉCRITURE QUI N'A PAS EU LIEU EST DITE À PART, ET ELLE REFUSE. Le plafond
            // est une décision de la borne : l'approbation tient, seul le miroir HTTP manque, et le
            // deux cent quatre reste juste. Une écriture ratée, elle, n'est décidée par personne — la
            // route la NOMME plutôt que de rendre « approuvée » sur un blocage inexistant, et le
            // geste est rejouable (le statut est déjà `approved`, une seconde approbation arme).
            // `P11.25-a` — la durée est celle de la RIPOSTE (`action.ban_ttl_s`, posée par le playbook qui l'a mise en
            // file ; NULL = `NETBAN_ACTION_TTL_S`, le cas d'une riposte créée à la main) : une durée non lue n'arme rien
            // et prend la voie de l'écriture ratée (registre `netban.non-arme`, 503 nommé), jamais le défaut.
            let pose = match duree_de_ban_de_la_riposte(&conn, id) {
                Ok(duree) => netban_upsert_sans_raccourcir(&conn, &canon, Some(now() + duree), "auto: action ban_ip", &au.name, "prod"),
                Err(e) => PoseDeBan::NonEcrit(cause_duree_de_ban_non_lue(&e)),
            };
            match pose {
                PoseDeBan::Arme => {}
                PoseDeBan::RefuseParLePlafond => {
                    let maillon = ledger_append(&conn, "netban.plafond", &format!("{canon} refusé : store live plein (action {id})"));
                    if let Some(cause) = maillon.cause_de_non_inscription() {
                        eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("actions", &format!("action {id} approuvée : miroir HTTP refusé par le plafond"), "netban.plafond", cause));
                    }
                }
                PoseDeBan::NonEcrit(moteur) => {
                    let maillon = ledger_append(&conn, "netban.non-arme", &format!("{canon} NON armé (action {id}) : {moteur}"));
                    if let Some(manque) = maillon.cause_de_non_inscription() {
                        eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("actions", &format!("action {id} approuvée : miroir HTTP NON armé"), "netban.non-arme", manque));
                    }
                    // `P10.29-l` (vague BF) — le texte du moteur reste au journal (et au registre, lu par l'administrateur
                    // seul) ; la réponse sert la phrase fixe entre parenthèses, sous la forme que lit l'instrument 102.
                    let cause = laisser_la_cause_au_journal("actions", &format!("ban de la riposte #{id} NON armé"), &au.tenant, &moteur);
                    return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_BAN_NON_ARME} ({cause})"));
                }
            }
        } else if kind == "unban_ip" {
            // `P4.7-k` — une levée qui n'a rien retiré SE DIT (le `#[must_use]` de la pose est
            // déplacé sur la levée : un ban qu'on croit levé est pire que pas de levée). REPRISE
            // 2026-08-29 : un ÉCHEC de la suppression ne se lit plus comme « rien à retirer ».
            //
            // `P10.31-u` — L'ISSUE DE LA LEVÉE EST CONSOMMÉE, COMME CELLE DE LA POSE. L'échec était
            // inscrit au registre, puis la route rendait le deux cent quatre muet de la réussite :
            // l'adresse restait bloquée et l'exploitant lisait « levé ». Il refuse désormais par un
            // cinq cent trois nommé (contrat de `netban_delete`) et le statut reste `approved`. Une
            // seconde approbation ne relève la levée que tant que la riposte n'est pas close : l'agent
            // (`actions_pending`) et le responder local réclament les ripostes sans hôte et les closent
            // (`done`), après quoi elle rend le deux cent quatre sans rien lever. La phrase ne promet
            // donc que `DELETE /api/netban/{ip}`. Une levée FAITE dont le maillon n'est pas entré le
            // dit à côté du succès (contrat de `netban_add`).
            match lever_le_miroir_http(&conn, &canon, "auto: action unban_ip") {
                LeveeDuMiroirHttp::Levee => {}
                LeveeDuMiroirHttp::LeveeSansTrace(cause) => {
                    let mut corps = json!({ "ok": true });
                    corps[CLE_REGISTRE_SANS_MAILLON] = json!(format!("{CAUSE_GESTE_SANS_TRACE} ({cause})"));
                    return Json(corps).into_response();
                }
                LeveeDuMiroirHttp::NonLevee { erreur, trace_manquante } => {
                    // `P10.29-l` (vague BG) — le texte du moteur (`netban_remove`, auth.rs) reste au journal `[actions]`
                    // (tenant de l'appelant) et au registre (`netban.remove.echec`, lu par l'administrateur seul) ; la
                    // réponse sert la phrase fixe entre parenthèses. La trace manquante est la cause du registre (ledger.rs),
                    // sans texte du moteur.
                    let erreur = laisser_la_cause_au_journal("actions", &format!("levée du ban de la riposte #{id} NON faite, le ban reste actif"), &au.tenant, &erreur);
                    let trace = match trace_manquante {
                        None => String::new(),
                        Some(c) => format!(" ; cet échec n'est PAS au registre non plus ({c})"),
                    };
                    return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_LEVEE_NON_FAITE} ({erreur}){trace}"));
                }
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

/// `P10.31-u` — la ligne du blocage HTTP n'a PAS pu être retirée : 503, et l'adresse reste bloquée.
/// Le seul geste promis est celui qui tient quel que soit le sort de la riposte : une nouvelle
/// approbation ne rejoue plus rien une fois la riposte close par l'agent ou le responder. `P10.29-l` (vague BG) : ses
/// parenthèses portent `CAUSE_DU_MOTEUR_LAISSEE_AU_JOURNAL`, et non plus le texte du moteur.
pub(crate) const CAUSE_LEVEE_NON_FAITE: &str =
    "LEVÉE IMPOSSIBLE : la ligne du blocage HTTP n'a pas pu être retirée, donc le ban est TOUJOURS \
     actif. La levée se fait directement par DELETE /api/netban/{ip} (approuver de nouveau la \
     riposte ne la rejoue pas une fois la riposte exécutée).";

/// `P10.31-u` — CE QU'UNE LEVÉE DU MIROIR HTTP REND À SES DEUX APPELANTS (`action_approve`, le
/// responder). Un type nommé, comme `PoseDeBan` : l'appelant ne tire pas « levé » sans avoir écrit
/// les deux autres cas.
#[must_use = "une levée de ban ratée, ou dont la trace manque, doit être rapportée — jamais avalée"]
#[derive(Debug)]
pub(crate) enum LeveeDuMiroirHttp {
    /// La suppression a eu lieu (zéro ligne comprise) et le registre porte `netban.remove`.
    Levee,
    /// La suppression a eu lieu, mais le registre n'a pas pris `netban.remove` — la cause est portée.
    LeveeSansTrace(String),
    /// La suppression n'a PAS eu lieu : le ban est toujours actif. `trace_manquante` porte la cause
    /// quand `netban.remove.echec` n'est pas entré non plus.
    NonLevee { erreur: String, trace_manquante: Option<String> },
}

/// `P10.31-u` — LA LEVÉE ET SON MAILLON, EN UN SEUL GESTE PARTAGÉ PAR LES DEUX APPELANTS. Le `detail`
/// du registre est celui d'avant, mot pour mot ; `origine` le distingue.
pub(crate) fn lever_le_miroir_http(conn: &Connection, canon: &str, origine: &str) -> LeveeDuMiroirHttp {
    match netban_remove(conn, canon) {
        Ok(retires) => {
            let maillon = ledger_append(conn, "netban.remove", &format!("{canon} retirés={retires} ({origine})"));
            match maillon.cause_de_non_inscription() {
                None => LeveeDuMiroirHttp::Levee,
                Some(cause) => LeveeDuMiroirHttp::LeveeSansTrace(cause.to_string()),
            }
        }
        Err(erreur) => {
            let maillon = ledger_append(conn, "netban.remove.echec", &format!("{canon} NON levé ({origine}) : {erreur}"));
            let trace_manquante = maillon.cause_de_non_inscription().map(str::to_string);
            LeveeDuMiroirHttp::NonLevee { erreur, trace_manquante }
        }
    }
}

/// `P10.31-u` — L'AVEU DU RESPONDER SUR SA LEVÉE. Il n'a ni réponse à servir ni bilan de tick : sa
/// seule consommation possible est un avertissement sur la sortie d'erreur, comme pour `action.exec`.
/// Il porte l'identifiant de l'action, jamais l'adresse visée. `None` sur le chemin nominal.
pub(crate) fn aveu_du_responder_sur_la_levee(id: i64, issue: &LeveeDuMiroirHttp) -> Option<String> {
    match issue {
        LeveeDuMiroirHttp::Levee => None,
        LeveeDuMiroirHttp::LeveeSansTrace(cause) => Some(format!(
            "[responder] WARN action {id} : miroir HTTP levé, mais le registre n'a PAS pris la levée ({cause})"
        )),
        LeveeDuMiroirHttp::NonLevee { erreur, trace_manquante } => Some(format!(
            "[responder] WARN action {id} : miroir HTTP NON levé, le ban HTTP est TOUJOURS actif ({erreur}){}",
            match trace_manquante {
                None => String::new(),
                Some(c) => format!(" ; cet échec n'est PAS au registre non plus ({c})"),
            }
        )),
    }
}

/// `P10.31-u` — LA LIGNE DE JOURNAL D'UN MAILLON DE RIPOSTE QUI N'EST PAS ENTRÉ. Les maillons de ce
/// fichier qui étaient posés sans être lus (verdict d'agent, miroir HTTP inanalysable, refusé par le
/// plafond ou non armé, ban manuel refusé, verdict du responder non écrit ou conservé) sont la SEULE
/// trace de ce qu'ils disent : manquants, ils se disent ici. La primitive avoue déjà la perte, mais
/// par son seul genre ; cette ligne ajoute l'action visée (ou le geste) et la cause du moteur, JAMAIS
/// la cible : le `detail` du registre la nomme, le journal non. Elle n'annule rien.
pub(crate) fn ligne_d_un_maillon_de_riposte_manquant(sujet: &str, geste: &str, genre: &str, cause: &str) -> String {
    format!("[{sujet}] WARN {geste} : le registre n'a PAS pris le maillon `{genre}` ({cause})")
}

/// `P10.31-u` — LE MIROIR HTTP DU RESPONDER, APRÈS UNE RIPOSTE EXÉCUTÉE ET CLOSE. Déplacé de
/// `respond_run` sans changement de comportement — le `continue` du saut franc devient un retour, et
/// l'aveu de la levée est RENDU à l'appelant qui l'émet — pour être EXÉCUTÉ par un témoin : la garde
/// englobante, la condition de pose et la branche de levée ne se relisent plus dans le source.
/// `None` quand il n'y a rien à avouer.
pub(crate) fn miroir_http_du_responder(conn: &Connection, id: i64, kind: &str, target: &str, status: &str, dry: bool) -> Option<String> {
    // BAN NATIF PLUME (chantier ② Phase 1) : quand le RESPONDER local exécute réellement un ban_ip/unban_ip,
    // synchronise AUSSI le store `net_ban` (blocage HTTP). Sur ce chemin (processus responder SÉPARÉ), le
    // reload ne rafraîchit que le cache de CE processus ; le daemon LIVE, lui, re-lit la table au tick de
    // maintenance (spawn_netban_maintenance) -> convergence. `action_approve`/`run_playbooks` couvrent déjà
    // le blocage IMMÉDIAT in-process ; ceci est le filet pour un chemin qui atteindrait 'approved' hors d'eux.
    if netban_from_actions_enabled() && status == "done" && !dry && (kind == "ban_ip" || kind == "unban_ip") {
        // REPRISE 2026-08-29 — le `kind` est dans la CONDITION : un `kill_pid`/`stop_service`
        // exécuté avec succès n'écrit plus une ligne `netban.forme` sur son PID ou son nom de
        // service (cf. `action_approve`). Le signal des ripostes d'adresse perdues reste lisible.
        // `P4.7-j` — même canonicaliseur unique qu'`action_approve` ; saut franc sur l'inanalysable.
        // `P10.31-u` — un maillon manquant du miroir est RENDU à l'appelant, qui l'émet comme l'aveu
        // de la levée : identifiant de l'action, jamais la cible.
        let canon = match ssrf_norm_ip(target.trim()) { Some(i) => i.to_string(), None => {
            let maillon = ledger_append(conn, "netban.forme", &format!("{target} : forme non analysable — aucun miroir HTTP (responder, {kind}, action {id})"));
            return maillon.cause_de_non_inscription().map(|cause| {
                ligne_d_un_maillon_de_riposte_manquant("responder", &format!("action {id} exécutée : cible inanalysable, aucun miroir HTTP"), "netban.forme", cause)
            });
        } };
        if kind == "ban_ip" && !ip_is_protected(&canon) {
            // REFUS SUR STORE PLEIN : tracé au ledger. L'enforcement RÉSEAU vient d'aboutir (`done`) —
            // seul le miroir HTTP manque, et c'est précisément ce que l'exploitant doit pouvoir lire.
            //
            // `P10.20-v` — L'ÉCRITURE RATÉE A SON PROPRE GENRE, DONC ELLE SE FILTRE. Elle ne
            // rejoue PAS l'action : l'enforcement réseau a abouti, et ce responder ne repasse
            // pas sur une action close. Ce qui manque est le miroir HTTP, et c'est dit.
            // `P11.25-a` — la durée est celle de la riposte exécutée (`duree_de_ban_de_la_riposte`), comme à l'approbation.
            // Une riposte SANS LIGNE dans la file (supprimée après sa clôture, ou miroir appelé hors file) ne porte
            // aucune durée propre : le défaut s'applique, comme avant v124. Une durée illisible, elle, n'arme rien.
            let pose = match duree_de_ban_de_la_riposte(conn, id) {
                Ok(duree) => netban_upsert_sans_raccourcir(conn, &canon, Some(now() + duree), "auto: responder ban_ip", "responder", "prod"),
                Err(rusqlite::Error::QueryReturnedNoRows) => netban_upsert_sans_raccourcir(conn, &canon, Some(now() + NETBAN_ACTION_TTL_S), "auto: responder ban_ip", "responder", "prod"),
                Err(e) => PoseDeBan::NonEcrit(cause_duree_de_ban_non_lue(&e)),
            };
            match pose {
                PoseDeBan::Arme => {}
                PoseDeBan::RefuseParLePlafond => {
                    let maillon = ledger_append(conn, "netban.plafond", &format!("{canon} refusé : store live plein (responder, action {id})"));
                    return maillon.cause_de_non_inscription().map(|cause| {
                        ligne_d_un_maillon_de_riposte_manquant("responder", &format!("action {id} exécutée : miroir HTTP refusé par le plafond"), "netban.plafond", cause)
                    });
                }
                PoseDeBan::NonEcrit(cause) => {
                    let maillon = ledger_append(conn, "netban.non-arme", &format!("{canon} NON armé (responder, action {id}) : {cause}"));
                    return maillon.cause_de_non_inscription().map(|manque| {
                        ligne_d_un_maillon_de_riposte_manquant("responder", &format!("action {id} exécutée : miroir HTTP NON armé"), "netban.non-arme", manque)
                    });
                }
            }
        } else if kind == "unban_ip" {
            // `P4.7-k` — le compte de la levée est DIT, jamais avalé (et son ÉCHEC aussi).
            // `P10.31-u` — l'issue de la levée ET de son maillon est consommée : un échec ou une
            // trace manquante sort en avertissement nommé (identifiant de l'action, pas l'adresse).
            let issue = lever_le_miroir_http(conn, &canon, "auto: responder unban_ip");
            return aveu_du_responder_sur_la_levee(id, &issue);
        }
    }
    None
}

/// `P11.25-a` — la cause portée quand la durée propre d'une riposte (`action.ban_ttl_s`) n'a pas été lue : ni le
/// miroir HTTP ni la commande CrowdSec ne sont posés avec une durée devinée.
pub(crate) const DUREE_DE_BAN_NON_LUE: &str = "durée du ban de cette riposte NON lue (colonne ban_ttl_s illisible ou hors borne) — rien n'est posé avec une durée devinée";

/// `P11.25-a` — la cause ENTIÈRE d'une durée non lue, telle que l'approbation, le miroir du responder et la commande
/// du responder l'écrivent : la phrase fixe `DUREE_DE_BAN_NON_LUE` suivie, entre parenthèses, du texte du moteur
/// (registre `netban.non-arme` et journal du responder ; le corps servi par l'approbation ne le porte pas).
pub(crate) fn cause_duree_de_ban_non_lue(e: &rusqlite::Error) -> String {
    format!("{DUREE_DE_BAN_NON_LUE} ({e})")
}

/// `P11.25-a` — LA DURÉE D'UN BAN POUR UNE RIPOSTE DE LA FILE : `action.ban_ttl_s` relue par identifiant, rendue
/// effective par `duree_de_ban_effective` (NULL = `NETBAN_ACTION_TTL_S`). Seul un playbook pose cette colonne
/// (`playbooks::poser_la_riposte_du_playbook`) : une riposte créée à la main (`action_create`) garde la durée
/// d'avant. Une lecture ratée ou une valeur hors borne rendent `Err` et l'appelant n'arme rien. Une ligne disparue rend
/// `Err(QueryReturnedNoRows)` : le miroir du responder (`miroir_http_du_responder`) la lit comme une riposte sans
/// durée propre et arme pour le défaut ; l'approbation (`action_approve`) et la commande du responder (`respond_run`,
/// voie CrowdSec, `ban_ip` seulement) la lisent comme une durée non lue.
pub(crate) fn duree_de_ban_de_la_riposte(conn: &Connection, id: i64) -> rusqlite::Result<i64> {
    let propre: Option<i64> = conn.query_row("SELECT ban_ttl_s FROM action WHERE id=?1", params![id], |r| r.get(0))?;
    duree_de_ban_effective(propre).map_err(|v| rusqlite::Error::IntegralValueOutOfRange(0, v))
}

/// AUTO-INTÉGRATION action->net_ban OPT-IN (anti blast-radius). DÉFAUT **OFF** :
/// une action `ban_ip` (surtout un auto-approve de playbook) ne bloque PAS d'office l'opérateur au niveau HTTP
/// plume — le canal PRIMAIRE reste l'API admin `/api/netban` (pilotée par admin-console). Activable
/// `PLUME_NETBAN_FROM_ACTIONS=1` quand l'opérateur veut que ses actions ban_ip s'auto-enforcent aussi au HTTP.
pub(crate) fn netban_from_actions_enabled() -> bool {
    matches!(
        std::env::var("PLUME_NETBAN_FROM_ACTIONS").unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Valide + CANONICALISE une IP pour un ban HTTP `net_ban`. Accepte IPv4 **ET
/// IPv6** (le gate HTTP voit l'IP réelle CF qui peut être v6 ; `action_valid` restait IPv4 pour le chemin nft hôte).
/// CANONICALISE (`IpAddr::to_string()`) -> l'entrée stockée matche EXACTEMENT l'IP calculée par `real_client_ip`
/// (fin du faux no-op `01.02.03.04`). Réutilise les gardes : jamais loopback/privé/opérateur/passerelle
/// (`ip_is_protected`), suspend sous engagement autorisé actif.
pub(crate) fn netban_validate_ip(ip: &str, db_path: &str) -> Result<String, String> {
    netban_validate_ip_ctx(ip, db_path, liste_protegee_declaree())
}
/// `P4.7-e` — même borne que `action_valid`, pour le ban HTTP posé à la main par un administrateur :
/// `protection_declaree` injecté, pour la même raison.
pub(crate) fn netban_validate_ip_ctx(ip: &str, db_path: &str, protection_declaree: bool) -> Result<String, String> {
    // `P4.7-j` — l'UNIQUE canonicaliseur du produit (il REPLIE `::ffff:a.b.c.d`, `parse + to_string`
    // non) : l'entrée stockée et l'IP calculée par `real_client_ip` se clent enfin sur la même VALEUR.
    let parsed = ssrf_norm_ip(ip).ok_or_else(|| "IP invalide".to_string())?;
    let canon = parsed.to_string();
    if ip_is_protected(&canon) {
        return Err("IP protégée (loopback/privée/opérateur/passerelle) — ban refusé".into());
    }
    if let Some(refus) = refus_de_ban_sans_liste_declaree(protection_declaree) {
        return Err(refus);
    }
    if engagement_enabled() && ip_in_active_engagement(&canon, db_path) {
        return Err("IP sous engagement autorisé actif — ban suspendu (détection/alerte inchangées)".into());
    }
    Ok(canon)
}

// ---------- BAN NATIF PLUME — API admin `/api/netban` (chantier ② Phase 1) ----------
// admin-only (route_min_role -> Admin, GET compris) : c'est le canal qu'admin-console (plan de contrôle) appelle
// pour pousser/retirer un blocage HTTP. Par-tenant (req_db). Garde-fous : jamais bannir loopback/privé/opérateur/
// passerelle + engagement (netban_validate_ip). ACCEPTE IPv4+IPv6, canonicalise.

/// GET /api/netban — liste les bans LIVE (net_ban) + le compte des bans ACTIFS (permanent OU expiry futur).
pub(crate) async fn netban_list(State(st): State<AppState>, Extension(au): Extension<AuthUser>) -> Json<Value> {
    crate::req_conn!(st, au, conn);
    let now_ts = now();
    // `P10.7-f` (rang 1) — LA LISTE DES BANS EST ENTIÈRE OU AVOUÉE, ET LE COMPTE AVEC ELLE. Avant : une
    // préparation ratée rendait `{"bans": [], "active": 0}` — le corps le plus rassurant qui soit sur une
    // surface de blocage — et `.map(|m| m.flatten().collect()).unwrap_or_default()` avalait une ligne
    // illisible, dont `active` (DÉRIVÉ de la liste) héritait sans le dire. Soldé en bloc ; sur échec,
    // `error` dans le corps et `active` à `null` : un compte DÉRIVÉ d'une liste non lue n'est pas un
    // compte, et `0` se lirait « aucune adresse n'est bannie, c'est établi ».
    let lues: rusqlite::Result<Vec<Value>> = conn
        .prepare("SELECT ip,reason,created_ts,expires_ts,created_by,env_id FROM net_ban ORDER BY created_ts DESC")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                let expires: Option<i64> = r.get(3)?;
                Ok(json!({
                    "ip": r.get::<_, String>(0)?,
                    "reason": r.get::<_, Option<String>>(1)?,
                    "created_ts": r.get::<_, Option<i64>>(2)?,
                    "expires_ts": expires,
                    "created_by": r.get::<_, Option<String>>(4)?,
                    "env_id": r.get::<_, String>(5)?,
                    "active": expires.map(|e| e > now_ts).unwrap_or(true),
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        });
    let bans: Vec<Value> = match lues {
        Ok(v) => v,
        Err(_) => {
            return Json(crate::handlers::liste_bornee::corps_de_liste_illisible(
                json!({
                    "active": Value::Null,
                    "charges": netban_cache().read().len(),
                    "cap": NETBAN_CACHE_CAP,
                    "tronque": netban_store_tronque(),
                }),
                "bans",
            ))
        }
    };
    let active = bans.iter().filter(|b| b["active"].as_bool().unwrap_or(false)).count();
    // CE QUE LA BORNE MÉMOIRE FAIT, DIT ICI. `charges` = entrées réellement portées par le store live
    // (ce qui bloque), `cap` = son plafond, `tronque` = la base porte plus de bans que le cache n'en
    // charge, donc certains ne bloquent PAS. Sans ces trois valeurs, un opérateur ne peut pas
    // distinguer « mon ban est actif » de « mon ban est enregistré ».
    Json(json!({
        "bans": bans,
        "active": active,
        "charges": netban_cache().read().len(),
        "cap": NETBAN_CACHE_CAP,
        "tronque": netban_store_tronque(),
    }))
}

/// POST /api/netban `{ip, ttl_s?, reason?}` + en-tête `x-plume-secret-des-gestes` — pose/rafraîchit un ban HTTP.
/// `ttl_s` absent/≤0 = PERMANENT.
///
/// `P11.25-a` — UN BAN NE RACCOURCIT JAMAIS UN BAN EN COURS, POSE D'UN ADMINISTRATEUR COMPRISE (décision de
/// l'exploitant du 2026-11-10). Sur une ligne en cours du même `env_id`, l'échéance demandée n'est prise que si elle
/// allonge (permanent l'emporte toujours) ; sinon la ligne reste entière. Qui veut raccourcir lève le ban
/// (`DELETE /api/netban/{ip}`) puis le repose : deux gestes tracés. La réponse dit ce qui TIENT : `expires_ts` est
/// l'échéance relue en base par l'écriture, et `issue_du_ban` vaut `pose`, `allonge` ou `conserve`
/// (`auth::IssueDuBanManuel`). La ligne `netban.add` porte la durée demandée et l'issue ; un ban conservé y ajoute
/// l'échéance et l'auteur du ban qui tient.
///
/// `P11.25-a` — LA POSE MANUELLE EXIGE LE DROIT D'ADMINISTRATEUR ET LE SECRET DES GESTES (`P10.24-m`, décision de
/// l'exploitant du 2026-12-04) : un ban coupe l'accès d'une adresse, et une session seule ne prouve pas qu'elle est
/// tenue par qui a le droit de le couper. Même ordre que les autres gestes gardés : le droit, puis la validation du
/// corps (un corps irrecevable n'engage aucun essai du secret), puis le secret, et seulement ensuite la connexion et
/// l'écriture — sans le secret, ni ligne `net_ban`, ni entrée du cache, ni ligne `netban.*` au registre. Un secret
/// faux est compté par le frein de la connexion ; sans fichier du secret, le refus est nommé.
pub(crate) async fn netban_add(
    State(st): State<AppState>,
    secret_des_gestes: crate::secret_des_gestes::SecretDesGestesPresente,
    Extension(au): Extension<AuthUser>,
    Json(b): Json<Value>,
) -> Response {
    if let Err(r) = require_admin(&au) { return r; } // défense en profondeur (route déjà admin-only)
    // Valide + CANONICALISE (IPv4/IPv6) : format + IP protégée refusée + engagement -> 400 explicite (anti
    // self-lockout). `ip` DEVIENT la forme canonique stockée (matche `real_client_ip` au gate).
    let ip = match netban_validate_ip(&b.trimmed("ip"), &req_db_path(&st, &au)) {
        Ok(c) => c,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, e),
    };
    let ttl = b.get("ttl_s").and_then(|v| v.as_i64()).filter(|t| *t > 0);
    // Le libellé du geste (registre et journal du refus) ne porte ni l'adresse ni la raison, texte libre.
    if let Err(refus) = crate::secret_des_gestes::exiger_le_secret_des_gestes(&st, &secret_des_gestes, &au.name, "pose manuelle d'un ban HTTP") {
        return refus;
    }
    let expires = ttl.map(|t| now() + t);
    let reason = b.str_field("reason");
    crate::req_conn!(st, au, conn);
    // STORE PLEIN -> REFUS EXPLICITE, jamais un 200 sur un ban qui ne bloquera rien. 507 (Insufficient
    // Storage) nomme la ressource épuisée : c'est le plafond du store live, pas la requête qui est fautive.
    //
    // `P10.20-v` — ET UNE ÉCRITURE QUI N'A PAS EU LIEU N'EST PLUS UN `ok: true`. C'était le site le
    // plus lourd de la primitive : la pose rendait « armé » quoi qu'il arrive, la route répondait
    // « fait » et posait `netban.add` au registre tamper-evident — un blocage inexistant ATTESTÉ dans
    // une trace non purgeable, sur la route même par laquelle un exploitant croit se protéger. Le
    // cinq cent trois nomme la cause et la distingue du plafond, qui lui reste un cinq cent sept.
    let tient = match netban_poser_sans_raccourcir_et_relire(&conn, &ip, expires, reason, &au.name, "prod") {
        PoseManuelleDeBan::Tient(t) => t,
        // `P10.31-u` — le maillon du refus est lu : manquant, il se dit au journal (ni l'adresse ni le
        // compte, que le `detail` porte) ; le refus servi ne change pas.
        PoseManuelleDeBan::RefuseParLePlafond => {
            let maillon = ledger_append(&conn, "netban.plafond", &format!("{ip} refusé : store live plein by={}", au.name));
            if let Some(cause) = maillon.cause_de_non_inscription() {
                eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("netban", "ban manuel refusé par le plafond", "netban.plafond", cause));
            }
            return err_json(
                StatusCode::INSUFFICIENT_STORAGE,
                format!("store de bans plein ({NETBAN_CACHE_CAP} IP) — libérer par DELETE /api/netban/{{ip}}, ou bloquer en amont (pare-feu/CDN)"),
            );
        }
        // Le `BEGIN` refusé : la forme commune a déjà dit le refus au journal `[netban]` et construit le 503 de ce geste
        // (son identifiant de corrélation est sur sa ligne `HTTP 503`) ; il est servi tel quel, aucune seconde réponse.
        PoseManuelleDeBan::NonOuverte(reponse) => {
            let maillon = ledger_append(&conn, "netban.non-arme", &format!("{ip} NON armé by={} : BEGIN refusé (dit au journal [netban])", au.name));
            if let Some(manque) = maillon.cause_de_non_inscription() {
                eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("netban", "ban manuel NON armé", "netban.non-arme", manque));
            }
            return reponse;
        }
        PoseManuelleDeBan::NonEcrit(moteur) => {
            let maillon = ledger_append(&conn, "netban.non-arme", &format!("{ip} NON armé by={} : {moteur}", au.name));
            if let Some(manque) = maillon.cause_de_non_inscription() {
                eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("netban", "ban manuel NON armé", "netban.non-arme", manque));
            }
            // `P10.29-l` (vague BF) — même geste que l'approbation : le texte du moteur au journal `[netban]` (ni l'adresse
            // ni le compte), la phrase fixe dans la réponse.
            let cause = laisser_la_cause_au_journal("netban", "ban manuel NON armé", &au.tenant, &moteur);
            return err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_BAN_NON_ARME} ({cause})"));
        }
    };
    // Le ban EST armé : l'aveu d'une trace manquante voyage à côté du succès, jamais à sa place.
    // La durée DEMANDÉE et l'issue ; un ban conservé dit en plus ce qui tient (échéance et auteur relus en base,
    // jamais la raison, texte libre d'une requête antérieure).
    let echeance = |e: Option<i64>| e.map(|t| t.to_string()).unwrap_or_else(|| "permanent".into());
    let mut detail = format!("{ip} ttl={} by={} issue={}", ttl.map(|t| t.to_string()).unwrap_or_else(|| "permanent".into()), au.name, tient.issue.mot());
    if tient.issue == IssueDuBanManuel::Conserve {
        // Une cellule illisible conservée se dit `illisible` : le ban tenu permanent n'est pas une échéance lue.
        let tient_jusqu_a = if tient.echeance_illisible { "illisible".to_string() } else { echeance(tient.expires_ts) };
        detail.push_str(&format!(" tient_jusqu_a={tient_jusqu_a} tient_par={}", tient.created_by.as_deref().unwrap_or("(vide)")));
    }
    let maillon = ledger_append(&conn, "netban.add", &detail);
    let mut corps = json!({ "ok": true, "ip": ip, "expires_ts": tient.expires_ts, "issue_du_ban": tient.issue.mot() });
    if let Some(cause) = maillon.cause_de_non_inscription() {
        corps[CLE_REGISTRE_SANS_MAILLON] = json!(format!("{CAUSE_GESTE_SANS_TRACE} ({cause})"));
    }
    Json(corps).into_response()
}

/// DELETE /api/netban/{ip} — retire un ban HTTP (réversibilité). Idempotent (retirer une IP absente = ok).
///
/// `P4.7-k` — LA VALVE DE RÉCUPÉRATION RENDAIT « FAIT » SUR UN BAN QU'ELLE NE POUVAIT PAS LEVER.
/// `netban_add` stocke la valeur CANONICALISÉE (`netban_validate_ip`) ; cette route effaçait
/// `WHERE ip=?1` sur la SAISIE BRUTE et répondait `{"ok": true}` INCONDITIONNELLEMENT. Un ban posé
/// via `::FFFF:203.0.113.7` (stocké `203.0.113.7`) n'était donc PAS levable par la MÊME saisie — et
/// l'API affirmait le contraire. C'est le chemin que `net_ban_exempt_path` exempte du gate
/// PRÉCISÉMENT pour qu'un opérateur banni par erreur puisse se débannir : un exploitant verrouillé
/// appelle cette route, lit « fait », et cherche ailleurs.
///
/// DEUX ÉCRITURES SONT EFFACÉES, ET C'EST DÉLIBÉRÉ — LA DIRECTION D'ERREUR D'UNE SOUPAPE EST « LEVER
/// PLUS », JAMAIS « LEVER MOINS ». La canonique ferme le défaut nommé ; la saisie BRUTE ferme un
/// résidu que la conception n'avait pas vu : avant ce lot, les miroirs automatiques
/// (`action_approve`, `run_playbooks`, le responder) écrivaient `unwrap_or_else(|_| raw)`, donc des
/// lignes `net_ban` PEUVENT porter une chaîne inanalysable (`010.0.0.1`). Refuser l'inanalysable en
/// 400 — ce que la conception proposait — aurait rendu ces lignes-là DÉFINITIVEMENT non levables,
/// c'est-à-dire le verrouillage même que cette clé nomme. La réponse PUBLIE le compte : `ok` reste
/// l'idempotence (la demande est honorée), `retires` dit ce qui a RÉELLEMENT été retiré.
pub(crate) async fn netban_delete(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(ip): Path<String>) -> Response {
    if let Err(r) = require_admin(&au) { return r; }
    let saisie = ip.trim().to_string();
    crate::req_conn!(st, au, conn);
    let canon = ssrf_norm_ip(&saisie).map(|i| i.to_string());
    // REPRISE 2026-08-29 — `0 retiré` NE PEUT PLUS VOULOIR DIRE « la suppression a ÉCHOUÉ ».
    // `netban_remove` avalait l'erreur SQL en `0` et la route répondait quand même `ok: true` : un
    // exploitant verrouillé qui appelle cette valve pendant une contention SQLite (ou sur une base
    // passée en lecture seule) lisait EXACTEMENT ce que la route lui aurait dit si aucun ban
    // n'existait — c'est le défaut de classification que cette clé prétend fermer, déplacé d'un
    // cran. L'échec est désormais un 503 qui NOMME la cause, et il est inscrit au journal : la
    // soupape dit « je n'ai pas pu », jamais « c'était déjà fait ».
    let mut retires = match netban_remove(&conn, &saisie) {
        Ok(n) => n,
        Err(e) => {
            let maillon = ledger_append(&conn, "netban.remove.echec", &format!("{saisie} NON levé by={} : {e}", au.name));
            let trace = mention_d_echec_sans_trace(&maillon);
            // `P10.29-l` — la phrase servie ne porte plus le texte du store (moteur) : il va au journal seul, avec
            // l'identifiant servi, sans l'adresse visée.
            let (cid, refus) = crate::err_json_et_identifiant(StatusCode::SERVICE_UNAVAILABLE, format!("levée de ban IMPOSSIBLE (store indisponible) — RÉESSAYER ; le ban est TOUJOURS actif{trace}"));
            eprintln!("[{}] [netban] WARN levée de ban NON faite, store indisponible, le ban reste actif ({e})", cid.unwrap_or_default());
            return refus;
        }
    };
    if let Some(c) = canon.as_deref() {
        if c != saisie {
            match netban_remove(&conn, c) {
                Ok(n) => retires += n,
                Err(e) => {
                    let maillon = ledger_append(&conn, "netban.remove.echec", &format!("{c} (canon de {saisie}) NON levé by={} : {e}", au.name));
                    let trace = mention_d_echec_sans_trace(&maillon);
                    // `P10.29-l` — même règle : le texte du store au journal seul, avec l'identifiant servi.
                    let (cid, refus) = crate::err_json_et_identifiant(StatusCode::SERVICE_UNAVAILABLE, format!("levée de ban PARTIELLE ({retires} retiré(s)) puis ÉCHEC sur la forme canonique — RÉESSAYER{trace}"));
                    eprintln!("[{}] [netban] WARN levée de ban PARTIELLE ({retires} retiré(s)), forme canonique NON levée ({e})", cid.unwrap_or_default());
                    return refus;
                }
            }
        }
    }
    // `P10.31-u` — LE MAILLON DE LA LEVÉE EST CONSOMMÉ (contrat de `netban_add`). La soupape de
    // récupération répondait « fait » que la ligne `netban.remove` soit entrée ou non : une levée
    // de ban pouvait manquer au registre tamper-evident sans que l'exploitant le sache (l'aveu ne
    // vivait que sur la sortie d'erreur). Le ban EST levé : l'aveu voyage à côté du succès, jamais
    // à sa place, et le corps nominal reste celui d'avant, clé pour clé.
    let maillon = ledger_append(&conn, "netban.remove", &format!("{saisie} canon={} retirés={retires} by={}", canon.as_deref().unwrap_or("(non analysable)"), au.name));
    let mut corps = json!({ "ok": true, "ip": saisie, "canon": canon, "retires": retires });
    if let Some(cause) = maillon.cause_de_non_inscription() {
        corps[CLE_REGISTRE_SANS_MAILLON] = json!(format!("{CAUSE_GESTE_SANS_TRACE} ({cause})"));
    }
    Json(corps).into_response()
}

/// `P10.31-u` — LA MENTION QU'UN REFUS DE LEVÉE AJOUTE QUAND SON PROPRE MAILLON (`netban.remove.echec`)
/// N'EST PAS ENTRÉ. Distincte de la phrase du cinq cent trois, qu'elle suit sans la changer ; elle
/// porte la cause du registre, jamais l'adresse visée. Vide sur le chemin nominal.
fn mention_d_echec_sans_trace(maillon: &crate::ledger::MaillonDeRegistre) -> String {
    match maillon.cause_de_non_inscription() {
        None => String::new(),
        Some(c) => format!(" ; cet échec n'est PAS au registre non plus ({c})"),
    }
}
/// `P10.20-w` — l'annulation n'a PAS pu être écrite : 503 nommé, et la riposte reste VIVANTE.
pub(crate) const CAUSE_ANNULATION_NON_ENREGISTREE: &str =
    "ANNULATION NON ENREGISTRÉE : le statut de la riposte n'a pas pu être écrit, donc elle est \
     TOUJOURS en file — elle reste approuvable, et un exécuteur d'hôte peut encore l'appliquer. Ce \
     n'est PAS « elle était déjà tranchée » : rien n'a été fait. Réessayez.";

/// L'identifiant ne désigne aucune riposte ENCORE annulable — absence ÉTABLIE (404).
pub(crate) const CAUSE_RIPOSTE_NON_ANNULABLE: &str =
    "riposte non annulable : aucune action en attente ou approuvée ne porte cet identifiant (elle \
     n'existe pas, ou elle est déjà tranchée) — rien n'a été écrit.";

/// `P10.20-w` — LE DEUX CENT QUATRE N'EST PLUS INCONDITIONNEL. L'ancienne forme avalait l'`UPDATE`
/// (`let _ = conn.execute(..)`) et rendait 204 quoi qu'il arrive : la console retirait la riposte de
/// l'écran, l'exploitant la lisait « annulée », et elle restait `pending` — donc approuvable, donc
/// exécutable par un responder. Aucun registre n'était touché, mais le succès affirmé à l'écran EST le
/// fait fabriqué. Les trois issues sont désormais SÉPARÉES, et le contrat de la route change avec :
/// annuler DEUX fois la même riposte rend un 404 nommé là où le second appel rendait 204. C'est la
/// perte d'une idempotence qui reposait sur une écriture non comptée — « rien n'a changé » y avait la
/// même réponse que « la riposte est annulée ». La console attrape déjà ce refus (`web/detection_admin.js`
/// enveloppe ce geste d'un `catch`).
pub(crate) async fn action_cancel(State(st): State<AppState>, Extension(au): Extension<AuthUser>, Path(id): Path<i64>) -> Response {
    crate::req_conn!(st, au, conn);
    match conn
        .execute("UPDATE action SET status='cancelled' WHERE id=?1 AND status IN ('pending','approved')", params![id])
        .map_err(|e| laisser_la_cause_au_journal("actions", &format!("annulation de la riposte #{id} NON écrite"), &au.tenant, &e))
    {
        Ok(0) => err_json(StatusCode::NOT_FOUND, CAUSE_RIPOSTE_NON_ANNULABLE),
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err_json(StatusCode::SERVICE_UNAVAILABLE, format!("{CAUSE_ANNULATION_NON_ENREGISTREE} ({e})")),
    }
}

/// Un exécutable est-il dans le PATH ? (pour déléguer aux enforcers existants).
pub(crate) fn which(cmd: &str) -> bool {
    std::env::var("PATH")
        .map(|p| p.split(':').any(|d| std::path::Path::new(d).join(cmd).is_file()))
        .unwrap_or(false)
}

/// Commande système pour une action validée -> (programme, args). Args directs (pas de shell).
/// Principe : DÉLÉGUER le ban d'IP aux enforcers réseau existants (CrowdSec/fail2ban) ; nft = fallback.
/// Durée CrowdSec = le défaut `NETBAN_ACTION_TTL_S` (`4h`) ; la durée d'une riposte précise passe par
/// `action_command_pour_la_duree`. `P11.25-a` : plus aucun appelant hors tests (le responder passe par
/// `platform_command_pour_la_duree`) — la forme à durée par défaut reste la référence des témoins.
#[cfg(test)]
pub(crate) fn action_command(kind: &str, target: &str, backend: &str, jail: &str) -> (String, Vec<String>) {
    action_command_pour_la_duree(kind, target, backend, jail, NETBAN_ACTION_TTL_S)
}

/// `P11.25-a` — la durée d'un ban telle que `cscli decisions add --duration` la reçoit : en heures entières
/// quand elle en est une (`4h` pour le défaut, la forme d'avant à l'octet), en secondes sinon (`5400s`).
pub(crate) fn duree_pour_cscli(duree_s: i64) -> String {
    if duree_s % 3600 == 0 {
        format!("{}h", duree_s / 3600)
    } else {
        format!("{duree_s}s")
    }
}

/// `P11.25-a` — `action_command` avec la durée du ban DE CETTE RIPOSTE (`duree_de_ban_de_la_riposte`) : seule la
/// voie CrowdSec la porte (`--duration`, `duree_pour_cscli`) ; fail2ban applique la durée de son jail. nft : le
/// démon POSE dans `inet plume blocklist`, sans expiration (le ban tient jusqu'à sa levée), et ignore donc la
/// durée ; l'agent de l'hôte (`collectors/respond.sh`), dans sa version qui applique la durée servie, pose dans
/// `inet plume blocklist_ttl` avec la durée effective (une version antérieure ne pose que dans `blocklist`). La
/// LEVÉE du démon couvre les deux sets : cette commande retire de `blocklist`, puis `respond_run` retire aussi de
/// `blocklist_ttl` (`second_retrait_nft`, `levee_nft_a_deux_sets`), chaque retrait classé ; set absent = absence.
pub(crate) fn action_command_pour_la_duree(kind: &str, target: &str, backend: &str, jail: &str, duree_s: i64) -> (String, Vec<String>) {
    let s = |v: &str| v.to_string();
    match kind {
        "ban_ip" => match backend {
            "crowdsec" => (s("cscli"), vec![s("decisions"), s("add"), s("--ip"), s(target), s("--duration"), duree_pour_cscli(duree_s), s("--reason"), s("plume")]),
            "fail2ban" => (s("fail2ban-client"), vec![s("set"), s(jail), s("banip"), s(target)]),
            _ => (s("nft"), vec![s("add"), s("element"), s("inet"), s("plume"), s("blocklist"), format!("{{ {target} }}")]),
        },
        "unban_ip" => match backend {
            "crowdsec" => (s("cscli"), vec![s("decisions"), s("delete"), s("--ip"), s(target)]),
            "fail2ban" => (s("fail2ban-client"), vec![s("set"), s(jail), s("unbanip"), s(target)]),
            _ => (s("nft"), vec![s("delete"), s("element"), s("inet"), s("plume"), s("blocklist"), format!("{{ {target} }}")]),
        },
        "kill_pid" => (s("kill"), vec![s("-TERM"), s(target)]),
        "stop_service" => (s("systemctl"), vec![s("stop"), s(target)]),
        _ => (s("true"), vec![]),
    }
}

/// `P11.25-a` — le set À EXPIRATION où l'agent de l'hôte pose ses bans, dans sa version qui applique la durée
/// servie (table `inet plume`, `flags timeout`, sa propre règle `drop`) ; une version antérieure ne le crée pas. Le
/// démon n'y pose jamais : il n'y retire qu'à la levée (`second_retrait_nft`), où un set absent est une absence.
pub(crate) const SET_NFT_DE_L_AGENT: &str = "blocklist_ttl";

/// `P11.25-a` — LE SECOND RETRAIT D'UNE LEVÉE nft : `nft delete element inet plume blocklist_ttl { <ip> }`, argv
/// FIXE (jamais `sh -c`), le seul point variable est la cible, au même slot typé `{ <ip> }` que la commande
/// principale. `Some` EXACTEMENT quand la commande principale est `nft delete element inet plume blocklist` :
/// plateforme `linux`, `unban_ip`, backend qui n'est ni `crowdsec` ni `fail2ban` (le bras `_` d'
/// `action_command_pour_la_duree`). `None` partout ailleurs : la pose nft (`ban_ip`), CrowdSec, fail2ban,
/// `kill_pid`, `stop_service` et les gabarits windows/pfsense/generic-appliance ne jouent qu'un argv.
pub(crate) fn second_retrait_nft(platform: &str, kind: &str, target: &str, backend: &str) -> Option<(String, Vec<String>)> {
    if platform != "linux" || kind != "unban_ip" || matches!(backend, "crowdsec" | "fail2ban") {
        return None;
    }
    let s = |v: &str| v.to_string();
    Some((s("nft"), vec![s("delete"), s("element"), s("inet"), s("plume"), s(SET_NFT_DE_L_AGENT), format!("{{ {target} }}")]))
}

/// Une commande du responder exécutée : réussie ou non, et ce qu'elle a rendu (sortie standard puis sortie
/// d'erreur ; vides, la commande et son statut ; `exec: …` si elle n'a pas pu partir). Corps d'avant, extrait.
fn executer_pour_le_responder(prog: &str, args: &[String]) -> (bool, String) {
    match std::process::Command::new(prog).args(args).output() {
        Ok(o) => {
            let mut txt = String::from_utf8_lossy(&o.stdout).into_owned();
            txt.push_str(&String::from_utf8_lossy(&o.stderr));
            if txt.trim().is_empty() {
                txt = format!("{prog} {} -> {}", args.join(" "), o.status);
            }
            (o.status.success(), txt)
        }
        Err(e) => (false, format!("exec: {e}")),
    }
}

/// `P11.25-a` — le message du noyau (`strerror(ENOENT)`) que `nft` écrit sur sa sortie d'erreur quand l'élément, le
/// set ou la table visés n'existent pas. Stable parce que le retrait est lancé sous `LC_ALL=C` : sous une autre
/// locale, ce message est traduit, et un message traduit n'est PAS reconnu (il reste un refus).
pub(crate) const MESSAGE_NFT_D_ABSENCE: &str = "No such file or directory";

/// `P11.25-a` — L'ISSUE D'UN RETRAIT nft, en trois : `nft delete element` rend le même code de sortie (1) pour une
/// adresse absente et pour tout autre refus ; seule sa sortie d'erreur les distingue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IssueDuRetraitNft {
    /// Code de sortie 0 : l'adresse était dans le set et n'y est plus.
    Retire,
    /// Code non nul ET sortie d'erreur qui porte `MESSAGE_NFT_D_ABSENCE` : l'adresse (ou le set) n'y était pas.
    Absent,
    /// Tout le reste : autre message, code non nul sans le message, commande qui ne part pas, signal. L'adresse peut
    /// rester bannie dans ce set.
    Refus,
}

impl IssueDuRetraitNft {
    fn nom(self) -> &'static str {
        match self {
            IssueDuRetraitNft::Retire => "retirée",
            IssueDuRetraitNft::Absent => "absente",
            IssueDuRetraitNft::Refus => "refus",
        }
    }
}

/// `P11.25-a` — classe un retrait nft QUI EST PARTI : `code` est le code de sortie (`None` = tué par un signal),
/// `sortie_d_erreur` sa seule sortie d'erreur (jamais la sortie standard). Une commande qui n'a pas pu partir ne
/// passe pas par ici : c'est un `Refus` (son texte `exec: …` porte lui aussi « No such file or directory »).
pub(crate) fn classer_le_retrait_nft(code: Option<i32>, sortie_d_erreur: &str) -> IssueDuRetraitNft {
    match code {
        Some(0) => IssueDuRetraitNft::Retire,
        Some(_) if sortie_d_erreur.contains(MESSAGE_NFT_D_ABSENCE) => IssueDuRetraitNft::Absent,
        _ => IssueDuRetraitNft::Refus,
    }
}

/// `P11.25-a` — LE VERDICT D'UNE LEVÉE nft À DEUX SETS : `done` SI ET SEULEMENT SI aucun des deux retraits n'est un
/// `Refus` ET au moins un est `Retire`. Un refus laisse l'adresse peut-être bannie dans son set, quoi qu'ait rendu
/// l'autre : `failed`. Deux absences : rien n'a été levé, `failed` (comme un retrait d'élément absent sur un argv).
pub(crate) fn verdict_des_deux_retraits_nft(premier: IssueDuRetraitNft, second: IssueDuRetraitNft) -> &'static str {
    let un_refus = premier == IssueDuRetraitNft::Refus || second == IssueDuRetraitNft::Refus;
    let un_retrait = premier == IssueDuRetraitNft::Retire || second == IssueDuRetraitNft::Retire;
    if !un_refus && un_retrait {
        "done"
    } else {
        "failed"
    }
}

/// `P11.25-a` — un retrait nft exécuté sous `LC_ALL=C` et `LANG=C` (posés dans l'environnement de la commande,
/// argv inchangé), classé par `classer_le_retrait_nft`, avec ce qu'il a rendu (même texte qu'
/// `executer_pour_le_responder`).
fn executer_un_retrait_nft(prog: &str, args: &[String]) -> (IssueDuRetraitNft, String) {
    match std::process::Command::new(prog).args(args).env("LC_ALL", "C").env("LANG", "C").output() {
        Ok(o) => {
            let sortie_d_erreur = String::from_utf8_lossy(&o.stderr).into_owned();
            let mut txt = String::from_utf8_lossy(&o.stdout).into_owned();
            txt.push_str(&sortie_d_erreur);
            if txt.trim().is_empty() {
                txt = format!("{prog} {} -> {}", args.join(" "), o.status);
            }
            (classer_le_retrait_nft(o.status.code(), &sortie_d_erreur), txt)
        }
        Err(e) => (IssueDuRetraitNft::Refus, format!("exec: {e}")),
    }
}

/// Borne de chaque part du résultat d'une levée nft à deux sets : les deux parts et leurs étiquettes tiennent
/// sous la borne de 500 caractères du résultat, si bien qu'une sortie longue du premier set ne masque pas le second.
const PART_D_UN_RETRAIT_NFT: usize = 230;

/// `P11.25-a` — UNE LEVÉE nft À DEUX SETS : retrait de `blocklist` (la commande principale), puis retrait de
/// `blocklist_ttl` (`second_retrait_nft`), tous deux tentés, chacun classé ; verdict par
/// `verdict_des_deux_retraits_nft`. Le texte nomme l'issue de chaque set suivie de ce que la commande a rendu,
/// chaque part bornée, le tout sous 500 caractères comme le résultat d'un seul argv.
fn levee_nft_a_deux_sets(premier: (&str, &[String]), second: &(String, Vec<String>)) -> (&'static str, String) {
    let (issue_du_premier, texte_du_premier) = executer_un_retrait_nft(premier.0, premier.1);
    let (issue_du_second, texte_du_second) = executer_un_retrait_nft(&second.0, &second.1);
    let part = |issue: IssueDuRetraitNft, t: &str| format!("{} ({})", issue.nom(), t.trim()).chars().take(PART_D_UN_RETRAIT_NFT).collect::<String>();
    // Sous 500 caractères par construction : deux parts de `PART_D_UN_RETRAIT_NFT` et les deux étiquettes fixes.
    (
        verdict_des_deux_retraits_nft(issue_du_premier, issue_du_second),
        format!("blocklist : {} | {SET_NFT_DE_L_AGENT} : {}", part(issue_du_premier, &texte_du_premier), part(issue_du_second, &texte_du_second)),
    )
}

// ===================================================================================================
// EXÉCUTEUR PAR-PLATEFORME (#20/#21) — DESCRIPTEUR pour le VOCAB FERMÉ (ban_ip/unban_ip/kill_pid/stop_service).
// -----------------------------------------------------------------------------------------------------
// Objectif : rendre pluggable UNIQUEMENT le « COMMENT » (la commande native) d'une action DÉJÀ validée sur
// une plateforme donnée — JAMAIS le « QUOI ». Le vocab reste FERMÉ (`action_kind_valid` intouché) : une
// action hors vocab est toujours rejetée en amont ; le descripteur ne fait que CHOISIR la commande native.
//
// GARDE-FOUS (non-négociables) :
//   * un gabarit = argv FIXE (programme + arguments littéraux), JAMAIS `sh -c`, JAMAIS de chaînage.
//   * le SEUL point variable = un slot TYPÉ ({ip}/{pid}/{service}), 1 par action, rempli par l'arg du vocab
//     DÉJÀ type-validé (action_valid) -> injection impossible (pas de shell + charset typé).
//   * tout métacaractère shell dans le gabarit, tout placeholder inconnu/non résolu -> gabarit REJETÉ.
//   * plateforme "linux" (DÉFAUT) = chemin nft/fail2ban historique `action_command` : BYTE-IDENTIQUE.
// ===================================================================================================

/// Slot TYPÉ autorisé dans un gabarit — ENSEMBLE FERMÉ, miroir des args du vocab fermé (1 slot par action).
/// Tout autre `{...}` dans un gabarit est un placeholder INCONNU -> le gabarit est rejeté au rendu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Slot {
    Ip,
    Pid,
    Service,
}
impl Slot {
    /// Le jeton textuel exact reconnu dans un gabarit (le SEUL substituable pour cette action).
    fn token(self) -> &'static str {
        match self {
            Slot::Ip => "{ip}",
            Slot::Pid => "{pid}",
            Slot::Service => "{service}",
        }
    }
    /// Slot attendu par un `action_kind` du vocab fermé (None = hors vocab -> aucun rendu possible).
    fn for_kind(kind: &str) -> Option<Slot> {
        match kind {
            "ban_ip" | "unban_ip" => Some(Slot::Ip),
            "kill_pid" => Some(Slot::Pid),
            "stop_service" => Some(Slot::Service),
            _ => None,
        }
    }
    /// Défense en profondeur : la cible respecte-t-elle la BORNE TYPÉE du slot ? (déjà garanti par
    /// `action_valid` en amont ; re-vérifié ici pour que le rendu soit sûr même appelé ISOLÉMENT.)
    /// LES TROIS ARMS APPELLENT LA BORNE D'`action_valid_ctx` — il n'y a plus AUCUN miroir ici, donc
    /// plus rien qui puisse dériver, et « jamais plus permissif que la validation amont » est vrai
    /// PAR CONSTRUCTION au lieu d'être une phrase. Le premier jet de `P4.7-b` n'avait déplacé que
    /// `Slot::Ip` et avait ÉCRIT que les deux autres étaient « plus étroits (`p > 0` contre
    /// `p > 300`) » : c'était l'inverse, et le témoin
    /// `le_rendu_type_n_est_jamais_plus_permissif_que_la_validation_amont` l'épingle désormais.
    fn target_ok(self, target: &str) -> bool {
        match self {
            // `P4.7-b` — CES TROIS LIGNES ÉTAIENT DES COPIES VERBATIM des clauses d'`action_valid_ctx`
            // (Ip : quatre clauses ; Service : trois), sous un commentaire qui disait « miroir STRICT »,
            // et Pid était une copie FAUSSE (`p > 0`). Ce sont des APPELS désormais.
            // REPRISE 2026-08-29 : `Slot::Ip` sert les DEUX sens (`for_kind` mappe `ban_ip` ET
            // `unban_ip` ici) et ne connaît pas le `kind`. Il applique donc la borne de la LEVÉE —
            // la plus large des deux, celle d'avant le lot — sinon le rendu du gabarit deviendrait
            // PLUS strict que la validation amont pour un unban, et rejouerait exactement le
            // verrouillage que `cible_de_levee_acceptee` vient de fermer. « Jamais plus permissif
            // que la validation amont » reste vrai : `action_valid_ctx` a déjà tranché le sens.
            Slot::Ip => cible_de_levee_acceptee(target),
            Slot::Pid => cible_de_kill_acceptee(target),
            Slot::Service => cible_de_stop_service_acceptee(target),
        }
    }
}

/// Métacaractères shell INTERDITS dans TOUT jeton de gabarit (programme ou argument). Les accolades `{}`
/// sont traitées À PART (délimiteurs de slot) : un `{`/`}` résiduel APRÈS substitution = placeholder inconnu.
/// L'espace est inclus : un jeton argv ne contient jamais d'espace (le gabarit brut est splité dessus).
const SHELL_META: &[char] = &[
    ';', '|', '&', '$', '`', '(', ')', '<', '>', '"', '\'', '*', '?', '~', '!', '#', '\\', '=', '\n', '\r', '\t', ' ',
];

/// Rend UN jeton d'argument : rejette les métacaractères, substitue le slot typé attendu, rejette tout
/// placeholder résiduel/inconnu. `=` est un métacaractère interdit ICI -> les gabarits `k=v` passent le
/// couple comme un seul jeton pré-formé côté `CmdTemplate` (voir windows) sans traverser cette fonction
/// via un split ; pour un gabarit brut admin on impose la forme `--flag valeur` (pas de `k=v`).
fn render_arg(tok: &str, slot: Slot, target: &str) -> Result<String, String> {
    if let Some(bad) = tok.chars().find(|c| SHELL_META.contains(c)) {
        return Err(format!("métacaractère shell interdit dans le gabarit ({bad:?}) : {tok:?}"));
    }
    let out = tok.replace(slot.token(), target);
    if out.contains('{') || out.contains('}') {
        return Err(format!("placeholder inconnu/non résolu dans le gabarit : {tok:?} (seul {} est permis)", slot.token()));
    }
    Ok(out)
}

/// Gabarit VETTÉ interne (windows/pfsense) : programme + arguments littéraux à trou typé. PAS un script.
struct CmdTemplate {
    prog: &'static str,
    args: &'static [&'static str],
}

/// Rend un gabarit VETTÉ (programme + args) en (prog, argv) sûr, pour l'action `kind`/`target`.
/// Ré-applique TOUS les garde-fous (défense en profondeur) : slot du vocab, charset cible, no-shell,
/// no-placeholder-inconnu. Les jetons `k=v` des gabarits internes (ex netsh `remoteip={ip}`) contiennent
/// `=` : ils sont substitués AVANT le contrôle métacaractère (le `=` littéral est ALORS toléré car il
/// provient d'un gabarit VETTÉ à la compilation, non d'une entrée). On distingue donc rendu interne vs brut.
fn render_vetted(tmpl: &CmdTemplate, kind: &str, target: &str) -> Result<(String, Vec<String>), String> {
    let slot = Slot::for_kind(kind).ok_or_else(|| format!("action hors vocab fermé : {kind}"))?;
    if !slot.target_ok(target) {
        return Err(format!("cible invalide pour le slot {} : {target:?}", slot.token()));
    }
    // le programme ne porte JAMAIS de slot ni de métacaractère.
    if tmpl.prog.is_empty() || tmpl.prog.chars().any(|c| SHELL_META.contains(&c) || c == '{' || c == '}') {
        return Err(format!("programme de gabarit invalide : {:?}", tmpl.prog));
    }
    let mut argv = Vec::with_capacity(tmpl.args.len());
    for raw in tmpl.args {
        // gabarit interne VETTÉ : on substitue d'abord le slot, puis on rejette tout {}/métacaractère
        // résiduel HORS `=` (toléré car il vient d'un littéral compilé `k=v`, jamais d'une entrée).
        let sub = raw.replace(slot.token(), target);
        if let Some(bad) = sub.chars().find(|c| SHELL_META.contains(c) && *c != '=') {
            return Err(format!("métacaractère shell interdit dans le gabarit interne ({bad:?}) : {raw:?}"));
        }
        if sub.contains('{') || sub.contains('}') {
            return Err(format!("placeholder inconnu/non résolu dans le gabarit interne : {raw:?}"));
        }
        argv.push(sub);
    }
    Ok((tmpl.prog.to_string(), argv))
}

/// Gabarit VETTÉ à la compilation pour (plateforme non-linux, action). None = paire non supportée.
/// Ces commandes NE lancent AUCUN shell : argv fixe, un seul slot typé. Elles reflètent le vocab fermé :
///   windows : netsh advfirewall (ban/unban) / taskkill (kill) / sc (stop).
///   pfsense : pfctl table plume_blocklist (ban/unban) / kill (kill) / service (stop) — base FreeBSD.
fn platform_template(platform: &str, kind: &str) -> Option<CmdTemplate> {
    match (platform, kind) {
        // --- WINDOWS ---------------------------------------------------------------------------------
        ("windows", "ban_ip") => Some(CmdTemplate {
            prog: "netsh",
            args: &["advfirewall", "firewall", "add", "rule", "name=plume-ban-{ip}", "dir=in", "action=block", "remoteip={ip}"],
        }),
        ("windows", "unban_ip") => Some(CmdTemplate {
            prog: "netsh",
            args: &["advfirewall", "firewall", "delete", "rule", "name=plume-ban-{ip}"],
        }),
        ("windows", "kill_pid") => Some(CmdTemplate { prog: "taskkill", args: &["/PID", "{pid}", "/F"] }),
        ("windows", "stop_service") => Some(CmdTemplate { prog: "sc", args: &["stop", "{service}"] }),
        // --- PFSENSE / FreeBSD ----------------------------------------------------------------------
        ("pfsense", "ban_ip") => Some(CmdTemplate { prog: "pfctl", args: &["-t", "plume_blocklist", "-T", "add", "{ip}"] }),
        ("pfsense", "unban_ip") => Some(CmdTemplate { prog: "pfctl", args: &["-t", "plume_blocklist", "-T", "delete", "{ip}"] }),
        ("pfsense", "kill_pid") => Some(CmdTemplate { prog: "kill", args: &["-TERM", "{pid}"] }),
        ("pfsense", "stop_service") => Some(CmdTemplate { prog: "service", args: &["{service}", "stop"] }),
        _ => None,
    }
}

/// Rend un gabarit BRUT admin-configuré (generic-appliance) : split sur les espaces (PAS de shell ->
/// pas d'expansion, pas de guillemets), 1er jeton = programme, jetons suivants = args à trou typé.
/// GARDE-FOUS DURS via `render_arg` : métacaractère (dont `=`) interdit -> forme `--flag valeur` imposée ;
/// placeholder inconnu interdit ; le programme ne porte ni slot ni métacaractère. Vide -> Err.
fn render_generic(raw: &str, kind: &str, target: &str) -> Result<(String, Vec<String>), String> {
    let slot = Slot::for_kind(kind).ok_or_else(|| format!("action hors vocab fermé : {kind}"))?;
    if !slot.target_ok(target) {
        return Err(format!("cible invalide pour le slot {} : {target:?}", slot.token()));
    }
    let mut toks = raw.split_whitespace();
    let prog = toks.next().ok_or_else(|| "gabarit generic vide".to_string())?;
    if prog.chars().any(|c| SHELL_META.contains(&c) || c == '{' || c == '}') {
        return Err(format!("programme de gabarit generic invalide : {prog:?}"));
    }
    let mut argv = Vec::new();
    for t in toks {
        argv.push(render_arg(t, slot, target)?);
    }
    Ok((prog.to_string(), argv))
}

/// POINT D'ENTRÉE : commande native FINALE pour (plateforme, action) du vocab fermé.
///   * "linux" (DÉFAUT) -> `action_command` intact (nft/fail2ban/crowdsec) : BYTE-IDENTIQUE.
///   * "windows"/"pfsense" -> gabarit VETTÉ compilé + substitution du slot typé.
///   * "generic-appliance" -> gabarit BRUT admin-configuré (`generic`) + substitution ; None -> Err.
/// `kind`/`target` sont supposés DÉJÀ validés par `action_valid` ; les garde-fous sont RÉ-appliqués (def-in-depth).
/// `P11.25-a` : plus aucun appelant hors tests (`respond_run` appelle `platform_command_pour_la_duree`).
#[cfg(test)]
pub(crate) fn platform_command(
    platform: &str,
    kind: &str,
    target: &str,
    backend: &str,
    jail: &str,
    generic: Option<&str>,
) -> Result<(String, Vec<String>), String> {
    platform_command_pour_la_duree(platform, kind, target, backend, jail, generic, NETBAN_ACTION_TTL_S)
}

/// `P11.25-a` — `platform_command` avec la durée du ban de la riposte : "linux" la passe à
/// `action_command_pour_la_duree` (voie CrowdSec) ; les gabarits windows/pfsense/generic-appliance n'ont pas de
/// créneau de durée (leur blocage reste jusqu'à la levée) et l'ignorent. Appelé par `respond_run`.
pub(crate) fn platform_command_pour_la_duree(
    platform: &str,
    kind: &str,
    target: &str,
    backend: &str,
    jail: &str,
    generic: Option<&str>,
    duree_s: i64,
) -> Result<(String, Vec<String>), String> {
    // le vocab reste FERMÉ : une action hors enum n'a AUCUN gabarit (verrou redondant avec action_kind_valid).
    if Slot::for_kind(kind).is_none() {
        return Err(format!("action hors vocab fermé : {kind}"));
    }
    match platform {
        "linux" => Ok(action_command_pour_la_duree(kind, target, backend, jail, duree_s)), // chemin historique : seule la durée CrowdSec suit la riposte
        "generic-appliance" => match generic {
            Some(raw) => render_generic(raw, kind, target),
            None => Err(format!("generic-appliance : gabarit admin manquant pour {kind} (PLUME_EXEC_GENERIC_{})", kind.to_uppercase())),
        },
        _ => match platform_template(platform, kind) {
            Some(t) => render_vetted(&t, kind, target),
            None => Err(format!("plateforme inconnue ou action non supportée : {platform}/{kind}")),
        },
    }
}

/// Résout le gabarit BRUT generic-appliance pour un `kind` depuis la config (`PLUME_EXEC_GENERIC_<KIND>`).
/// Retour None si non configuré (le rendu échouera proprement -> action `blocked`, jamais d'exécution floue).
pub(crate) fn generic_template_for(conf: &std::collections::HashMap<String, String>, kind: &str) -> Option<String> {
    let key = format!("PLUME_EXEC_GENERIC_{}", kind.to_uppercase());
    let v = cfg(conf, &key, ""); // env PLUME_EXEC_GENERIC_* > conf > "" (non configuré)
    let v = v.trim().to_string();
    if v.is_empty() { None } else { Some(v) }
}

/// Crée (idempotent) l'infra nft dédiée à Plume pour les bans — table `inet plume` SÉPARÉE du ruleset existant.
pub(crate) fn ensure_nft_blocklist() {
    use std::process::Command;
    let runs: [&[&str]; 4] = [
        &["add", "table", "inet", "plume"],
        &["add", "set", "inet", "plume", "blocklist", "{ type ipv4_addr; }"],
        &["add", "chain", "inet", "plume", "input", "{ type filter hook input priority -150; policy accept; }"],
        &["add", "rule", "inet", "plume", "input", "ip", "saddr", "@blocklist", "drop"],
    ];
    for r in runs {
        let _ = Command::new("nft").args(r).status(); // idempotent : « File exists » ignoré
    }
}
/// LES ACTIONS QUE CE RESPONDER RÉCLAME — UN SEUL AUTEUR POUR CET ÉNONCÉ (`S33`).
///
/// `?1` = l'identité de cet hôte, `?2` = 1 si elle a été LUE. Les actions NON CIBLÉES (`host` NULL ou
/// vide) disent « n'importe quel hôte », et cette phrase reste vraie même quand on ne sait pas son
/// propre nom : elles sont réclamées dans les deux cas. Les actions CIBLÉES exigent une identité
/// LUE — sans quoi elles seraient appariées à un nom inventé, et exécutées sur la mauvaise machine.
///
/// La constante existe pour que le test exerce l'énoncé du PRODUIT et non une recopie : une paraphrase
/// resterait verte le jour où celui-ci changerait.
/// `P4.7-f` — UNE RÉCLAMATION D'AGENT VAUT PENDANT CE DÉLAI : au-delà, l'agent est tenu pour planté et
/// l'action est re-remise à un agent par `actions_pending`. Le responder local la relit aussi passé ce
/// délai, mais `P10.21-n` : il ne l'exécute plus, il la dit (une réclamation est une riposte remise, qui a
/// pu avoir lieu). Une seule valeur, lue par les deux : deux fenêtres différentes referaient la course que
/// cette clé ferme.
pub(crate) const RECLAMATION_PERIMEE_S: i64 = 300;

/// La clause d'hôte du responder local (`S33`), écrite une fois pour sa lecture et son intention :
/// ?1 = identité, ?2 = identité lue (0/1).
macro_rules! hote_du_responder_local {
    () => {
        "(host IS NULL OR host='' OR (?2 = 1 AND host = ?1))"
    };
}

/// `P10.21-n` — LES ACTIONS QUE CE RESPONDER EXAMINE : approuvées, non ciblées ou ciblant cette machine
/// — ET que personne n'a réclamées récemment (`P4.7-f`) : le central ne double plus un agent qui tient
/// déjà le dossier, lui qui lit la liste d'épargne que le central n'a pas. Paramètres : ?1 = identité,
/// ?2 = identité lue (0/1), ?3 = maintenant, ?4 = délai de péremption d'une réclamation. Colonnes :
/// identifiant, genre, cible, simulation, puis `reclamee` (une réclamation, forcément périmée ici),
/// `commencee_ici` (la ligne porte `intention_du_responder_local!`) et `deja_dite` (la ligne porte une mention
/// « dite » : `intention_du_responder_local_dite!` ou `reclamation_d_agent_perimee_dite!`) : `respond_run` se tait
/// sur une ligne déjà dite, DIT une fois une ligne commencée ou réclamée, et n'exécute que les autres. Les colonnes
/// sont des `IS`, jamais `IN` : un `result` NULL rendrait NULL, illisible en booléen, et le tour entier serait
/// sauté. La fenêtre est celle de l'agent
/// (`reclamation_libre_ou_perimee!`), écrite une fois ; hôte et genre diffèrent À DESSEIN : ce responder
/// exécute tout le vocabulaire fermé, l'agent ne réclame que ban et levée, et la clause d'hôte suit
/// l'identité lue (`S33`).
pub(crate) const ACTIONS_A_RECLAMER_ICI: &str = concat!(
    "SELECT id,kind,target,dry_run,claimed_ts IS NOT NULL,result IS '",
    intention_du_responder_local!(),
    "',(result IS '",
    intention_du_responder_local_dite!(),
    "' OR result IS '",
    reclamation_d_agent_perimee_dite!(),
    "') FROM action WHERE status='approved' AND ",
    hote_du_responder_local!(),
    " AND ",
    reclamation_libre_ou_perimee!("?3", "?4")
);

/// `P10.21-n` — L'INTENTION, ÉCRITE AVANT TOUTE EXÉCUTION. Elle pose `claimed_ts` (un agent ne réclame
/// plus la ligne pendant la fenêtre) et `intention_du_responder_local!` dans `result` (ni un agent ni ce
/// responder ne la reprennent une fois la fenêtre passée), sur une ligne encore approuvée, de cet hôte,
/// et que PERSONNE n'a réclamée : un agent ou un autre passage de ce responder qui l'a prise entre la
/// lecture et l'intention l'emporte (zéro ligne). ?1 = identité, ?2 = identité lue (0/1),
/// ?3 = maintenant, ?4 = identifiant de l'action.
pub(crate) const SQL_INTENTION_DU_RESPONDER_LOCAL: &str = concat!(
    "UPDATE action SET claimed_ts=?3, result='",
    intention_du_responder_local!(),
    "' WHERE id=?4 AND status='approved' AND ",
    hote_du_responder_local!(),
    " AND ",
    reclamation_libre!()
);

/// `P10.21-n` — UNE RIPOSTE COMMENCÉE, DITE : sa mention d'intention devient `intention_du_responder_local_dite!`,
/// sur une ligne encore approuvée qui porte toujours l'intention (un verdict posé entre-temps l'emporte). ?1 =
/// identifiant de l'action.
pub(crate) const SQL_DIRE_UNE_RIPOSTE_COMMENCEE: &str = concat!(
    "UPDATE action SET result='",
    intention_du_responder_local_dite!(),
    "' WHERE id=?1 AND status='approved' AND result IS '",
    intention_du_responder_local!(),
    "'"
);

/// `P10.21-n` — UNE RIPOSTE RÉCLAMÉE PAR UN AGENT, DITE : `reclamation_d_agent_perimee_dite!` dans `result`, sur une
/// ligne encore approuvée et réclamée, qui ne porte pas une mention du responder local (une intention n'est jamais
/// remplacée par celle-ci). ?1 = identifiant de l'action.
pub(crate) const SQL_DIRE_UNE_RIPOSTE_RECLAMEE: &str = concat!(
    "UPDATE action SET result='",
    reclamation_d_agent_perimee_dite!(),
    "' WHERE id=?1 AND status='approved' AND claimed_ts IS NOT NULL AND result IS NOT '",
    intention_du_responder_local!(),
    "' AND result IS NOT '",
    intention_du_responder_local_dite!(),
    "'"
);

/// `P10.21-n` — la mention « dite » n'a pas été écrite : la riposte sera redite au passage suivant.
pub(crate) const MENTION_DITE_NON_ECRITE: &str =
    "la mention « dite » n'a pas été écrite : la riposte sera redite au passage suivant.";

/// `P10.21-n` — ce que l'écriture de l'intention a rendu. Trois issues : seule `Ecrite` laisse exécuter.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IntentionDuResponder {
    /// La ligne porte l'intention de CE passage : l'exécution peut partir.
    Ecrite,
    /// Aucune ligne n'a pris l'intention : réclamée, close ou annulée entre la lecture et l'intention,
    /// ou écriture sans effet. Rien n'est exécuté.
    NonPrise,
    /// L'écriture a été refusée — la cause du moteur. Rien n'est exécuté.
    NonEcrite(String),
}

/// Écrit l'intention de ce responder sur l'action `id` (`SQL_INTENTION_DU_RESPONDER_LOCAL`) et rend son
/// issue. Séparée de `respond_run` pour être exercée sur deux connexions entrelacées.
pub(crate) fn ecrire_l_intention_du_responder(conn: &Connection, id: i64, me: &str, identite_lue: bool, now_ts: i64) -> IntentionDuResponder {
    match conn.execute(SQL_INTENTION_DU_RESPONDER_LOCAL, params![me, i64::from(identite_lue), now_ts, id]) {
        Ok(1) => IntentionDuResponder::Ecrite,
        Ok(_) => IntentionDuResponder::NonPrise,
        Err(e) => IntentionDuResponder::NonEcrite(e.to_string()),
    }
}

/// `P10.21-n` — une riposte dont l'intention est écrite et qu'aucun verdict n'a close dans le délai de
/// réclamation. Dite au journal (identifiant seul) UNE fois (`SQL_DIRE_UNE_RIPOSTE_COMMENCEE`), jamais rejouée.
pub(crate) const RIPOSTE_COMMENCEE_SANS_VERDICT: &str =
    "son exécution a été commencée par un passage du responder local (intention écrite) et aucun verdict \
     n'a été posé dans le délai de réclamation : elle a pu avoir lieu. Elle n'est PAS rejouée ; à trancher \
     par l'exploitant (annuler la riposte, ou la recréer). Dite une seule fois.";

/// `P10.21-n` — une riposte réclamée par un agent dont le verdict n'est pas venu dans le délai de
/// réclamation (hôte à la fois central et agent, même identité). Dite UNE fois (`SQL_DIRE_UNE_RIPOSTE_RECLAMEE`),
/// jamais exécutée ici.
pub(crate) const RIPOSTE_RECLAMEE_PAR_UN_AGENT: &str =
    "elle a été réclamée par un agent dont le verdict n'est pas venu dans le délai de réclamation : elle a \
     pu être exécutée. Elle n'est PAS exécutée ici ; elle reste réclamable par l'agent. Dite une seule fois.";

/// `P10.21-n` — l'intention n'a pris aucune ligne : rien n'est exécuté ce tour-ci.
pub(crate) const INTENTION_NON_PRISE: &str =
    "l'intention d'exécution n'a pris aucune ligne (réclamée, close ou annulée entre la lecture et \
     l'intention, ou écriture sans effet) : rien n'est exécuté.";

/// `P10.21-n` — l'intention a été refusée par la base : rien n'est exécuté ce tour-ci.
pub(crate) const INTENTION_NON_ECRITE: &str =
    "INTENTION NON ÉCRITE : la trace qui précède l'exécution n'a pas pu être écrite, donc la riposte n'est \
     PAS exécutée (exécutée sans trace, une interruption la ferait rejouer) ; elle reste approuvée et un \
     passage suivant la relit.";

/// `P4.7-f` — LA CLÔTURE D'UNE ACTION NE REMPLACE JAMAIS UN VERDICT DÉJÀ POSÉ : elle n'écrit que sur une
/// action encore `approved`. Un agent qui a posté « adresse épargnée » a le dernier mot ; le responder
/// local, s'il arrive après, le DIT au journal au lieu de l'écraser.
pub(crate) const SQL_CLORE_UNE_ACTION_APPROUVEE: &str =
    "UPDATE action SET status=?2, result=?3, done_ts=?4 WHERE id=?1 AND status='approved'";

/// QUELLE IDENTITÉ CE RESPONDER OPPOSE AUX ACTIONS CIBLÉES, ET S'IL EN A UNE — pur, donc exerçable.
///
/// L'étiquette posée par l'exploitant (`PLUME_HOST_LABEL`) prime : c'est une décision explicite, elle
/// n'a pas à être mesurée. À défaut, l'identité vient de la mesure — et si celle-ci n'a rien pu
/// établir, il n'y a PAS de troisième valeur. L'ancienne forme repliait sur `localhost` : un nom
/// d'hôte plausible ment mieux qu'un zéro, car il est indiscernable d'une lecture réussie. Deux
/// conséquences, opposées et toutes deux muettes : les actions visant le VRAI nom de cette machine
/// dormaient indéfiniment en `approved` — une réponse décidée par un analyste ne s'exécutait jamais —
/// pendant que celles visant une AUTRE machine réellement nommée `localhost` s'exécutaient ici. Une
/// action appliquée au mauvais hôte est un incident, pas un manque de signal.
///
/// L'aveu part sur la sortie d'erreur ET dans `/metrics`, où `plume_host_identity_lisible` porte la
/// cause : une garde éteinte doit se voir, sans quoi elle est indiscernable d'une garde satisfaite.
pub(crate) fn identite_pour_reclamation(
    etiquette: &str,
    mesure: crate::mesure_environnement::Mesure<String>,
) -> (String, bool) {
    if !etiquette.is_empty() {
        return (etiquette.to_string(), true);
    }
    match mesure {
        crate::mesure_environnement::Mesure::Lue(h) => (h, true),
        crate::mesure_environnement::Mesure::Illisible { cause, detail } => {
            eprintln!(
                "[responder] identité de l'hôte ILLISIBLE ({cause}) : {detail} — les actions CIBLÉES ne \
                 sont pas réclamées ici (les apparier sans identité les appliquerait peut-être au mauvais \
                 hôte) ; les actions non ciblées restent traitées"
            );
            (String::new(), false)
        }
    }
}


/// `P10.20-q` — CE QUE LA RELECTURE DU VERDICT CONSERVÉ A DONNÉ. Trois issues, parce que la ligne du
/// registre tamper-evident les écrit différemment et qu'un appelant qui les confondrait y remettrait
/// un fait fabriqué. `Lu` est un verdict établi ; `LigneDisparue` est une absence établie (la
/// clôture a vu la ligne, la relecture ne la voit plus) ; `NonRelu` est une lecture qui N'A PAS EU
/// LIEU — la seule des trois qui ne dit rien sur les données, et celle que `unwrap_or_default()`
/// écrasait sur la précédente.
pub(crate) enum VerdictConserve {
    /// Le statut conservé a été lu.
    Lu(String),
    /// Aucune ligne ne porte cet identifiant : rien n'est conservé, et c'est un fait.
    LigneDisparue,
    /// La lecture a échoué — la cause, pour que le registre la porte.
    NonRelu(String),
}

/// `P10.20-w` — CE QUE LA CLÔTURE GARDÉE D'UNE ACTION REND. Trois issues, parce que `unwrap_or(0)`
/// en confondait deux : « aucune ligne n'était encore `approved` » — un verdict plus informé est
/// déjà posé, et le conserver est juste — et « la base n'a pas pris l'écriture », où personne n'a
/// tranché quoi que ce soit. Séparée de `respond_run` pour la même raison que `verdict_conserve_relu`
/// juste en dessous : elle s'exerce sur une connexion abîmée sans faire tourner le responder root.
pub(crate) enum ClotureDeRiposte {
    /// La ligne est écrite : ce responder a posé le verdict.
    Posee,
    /// Aucune ligne n'était encore `approved` : un verdict PLUS INFORMÉ est déjà posé, il est conservé.
    VerdictDejaPose,
    /// L'écriture n'a pas eu lieu — la cause est portée. L'action reste telle qu'elle était.
    NonEcrite(String),
}

/// Clôt une action encore `approved` avec le verdict de ce responder, et COMPTE les lignes écrites.
pub(crate) fn clore_une_action_approuvee(conn: &Connection, id: i64, status: &str, result: &str) -> ClotureDeRiposte {
    match conn.execute(SQL_CLORE_UNE_ACTION_APPROUVEE, params![id, status, result, now()]) {
        Ok(0) => ClotureDeRiposte::VerdictDejaPose,
        Ok(_) => ClotureDeRiposte::Posee,
        Err(e) => ClotureDeRiposte::NonEcrite(e.to_string()),
    }
}

/// Relit le statut CONSERVÉ d'une action que la clôture gardée n'a pas écrite. Séparée de
/// `respond_run` pour être exerçable sur une connexion abîmée sans faire tourner le responder root.
pub(crate) fn verdict_conserve_relu(conn: &Connection, id: i64) -> VerdictConserve {
    use rusqlite::OptionalExtension as _;
    match conn
        .query_row("SELECT COALESCE(status,'') FROM action WHERE id=?1", params![id], |r| r.get::<_, String>(0))
        .optional()
    {
        Ok(Some(v)) => VerdictConserve::Lu(v),
        Ok(None) => VerdictConserve::LigneDisparue,
        Err(e) => VerdictConserve::NonRelu(e.to_string()),
    }
}

/// `P10.21-n` — écrit la mention « dite » d'une ligne écartée (`sql` : `SQL_DIRE_UNE_RIPOSTE_COMMENCEE` ou
/// `SQL_DIRE_UNE_RIPOSTE_RECLAMEE`). Zéro ligne (verdict posé entre-temps) est juste : rien à redire. Refusée par la
/// base : dit, et la ligne sera redite au passage suivant.
fn dire_une_seule_fois(conn: &Connection, id: i64, sql: &str) {
    if let Err(e) = conn.execute(sql, params![id]) {
        eprintln!("[responder] WARN action {id} : {MENTION_DITE_NON_ECRITE} ({e})");
    }
}

/// Sous-commande `plume-daemon respond` (exécutée en ROOT par plume-respond) : n'exécute QUE les actions
/// approuvées + allowlistées + validées ; dry-run -> aucune modif ; tout est journalisé dans `action`.
pub(crate) fn respond_run() {
    let conf = load_config();
    let db_path = cfg(&conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
    // CE RESPONDER TOURNE EN ROOT (systemd/plume-respond.service, timer 20 s) ET IL ÉCRIT : il change
    // le statut des actions et pose `done_ts`. Il passe donc par LA PORTE, comme le daemon. Mesuré
    // avant ce correctif, avec le vrai binaire : sur une base estampillée 111 amputée de `net_ban` —
    // celle où `plume-daemon token` sortait en 1 sans rien écrire — `respond` sortait en 0 et écrivait
    // (action 1 `approved` -> `failed`, `done_ts` posé) ; et sur une base en retard de 5 migrations, il
    // écrivait aussi sans migrer ni refuser. C'est l'asymétrie exacte que ce chantier voulait retirer :
    // le daemon refusait bruyamment de SERVIR pendant que le responder root continuait d'EXÉCUTER.
    // `P10.33-g` — ce responder tourne en ROOT, souvent avant le premier démarrage : sur une base
    // absente, la porte la créerait sans la clé du démon, donc EN CLAIR, et pour de bon.
    if let Err(e) = refuser_une_base_absente(&db_path, "respond") {
        eprintln!("{e} — AUCUNE action exécutée. Arrêt propre.");
        std::process::exit(1);
    }
    let conn = match PreparedDb::open(&db_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[schema] respond : {e} — AUCUNE action exécutée. Arrêt propre.");
            std::process::exit(1);
        }
    };
    // LA LISTE DE `stop_service` — SON CHEMIN SE POSE, ET SON CONTENU EST DE SA POLITIQUE (`P4.7-a`).
    // Le chemin était écrit EN DUR ici, donc ni exerçable ni séparable de la liste de l'agent ; il
    // se pose désormais par `PLUME_STOP_SERVICE_ALLOW`, dont le DÉFAUT est le chemin historique (le
    // comportement d'une installation qui ne pose rien est inchangé). Ce levier porte un nom PROPRE
    // et non `PLUME_RESPONDER_ALLOW`, qui désigne déjà la liste des adresses à ne jamais bannir de
    // l'agent : deux politiques sous un même nom sont exactement le défaut que cette clé ferme.
    let chemin_allow = cfg(&conf, "PLUME_STOP_SERVICE_ALLOW", "/etc/plume/responder.allow");
    let allow = allowlist_stop_service(std::fs::read_to_string(&chemin_allow));
    // `P4.7-c` — LA LISTE D'ÉPARGNE DU CENTRAL EST LUE, ET PAS ICI : elle entre dans la protection par
    // `ledger::denylist_depuis` (levier PROPRE `PLUME_CENTRAL_BAN_EXEMPT_FILE`, défaut = le fichier au nom
    // distinct que l'installateur d'agent sème), si bien que `action_valid`, rejoué sur chaque action
    // réclamée ci-dessous, refuse un ban sur une adresse épargnée en NOMMANT l'épargne — comme le font la
    // création, l'approbation, les playbooks et le ban HTTP à la main, qui consultent la même protection.
    // Ce qui en reste hors : la DISTRIBUTION aux agents (`actions_pending`) ne revalide rien, et un blocage
    // déjà posé ne se lève que par `unban_ip`. Jusqu'au 2026-09-10, ce responder ne lisait AUCUNE liste
    // d'épargne (seule celle de `stop_service` était chargée, sous sa seule branche) : sur une machine à
    // la fois centrale et agent, un ban réclamé ici partait avant que `collectors/respond.sh` ne le voie.
    let jail = cfg(&conf, "PLUME_FAIL2BAN_JAIL", "sshd");
    // déléguer le ban à l'IPS existant ; nft = fallback seulement
    let backend = match cfg(&conf, "PLUME_BAN_BACKEND", "auto").as_str() {
        "auto" => {
            if which("cscli") { "crowdsec".to_string() }
            else if which("fail2ban-client") { "fail2ban".to_string() }
            else { "nft".to_string() }
        }
        other => other.to_string(),
    };
    // Le central n'applique QUE ses actions locales (host NULL/vide/hostname local) ; les actions
    // ciblant un autre hôte sont laissées 'approved' -> réclamées par l'agent de cet hôte (/api/actions/pending).
    // Plateforme d'EXÉCUTION de ce responder (#20/#21). DÉFAUT "linux" = chemin nft/fail2ban historique ->
    // BYTE-IDENTIQUE. Un responder tournant sur/pour un endpoint non-linux pose PLUME_EXEC_PLATFORM ;
    // le vocab reste FERMÉ, seule la commande native change (cf platform_command).
    let platform = cfg(&conf, "PLUME_EXEC_PLATFORM", "linux");
    // S33 — QUI SUIS-JE ? C'EST CETTE RÉPONSE QUI DÉCIDE CE QUI S'EXÉCUTE ICI, et elle ne s'invente pas.
    // L'ancienne forme repliait sur `localhost` quand `/etc/hostname` n'était pas lisible et que
    // `$HOSTNAME` n'était pas posé. Un nom d'hôte plausible ment mieux qu'un zéro : les actions
    // ciblant le VRAI nom de cette machine dormaient indéfiniment en `approved` — une réponse décidée
    // par un analyste ne s'exécutait jamais, et rien ne le comptait — pendant que celles visant une
    // AUTRE machine réellement nommée `localhost` s'exécutaient ici. Une action appliquée au mauvais
    // hôte est un incident, pas un manque de signal.
    // CE QU'ON FAIT À LA PLACE, et l'arbitrage est écrit : les actions NON CIBLÉES (`host` NULL ou
    // vide) restent exécutées — elles disent « n'importe quel hôte », et cette phrase reste vraie
    // quand on ne sait pas son propre nom. Les actions CIBLÉES sont laissées intactes : elles ne
    // peuvent pas être appariées sans identité, et les apparier au hasard serait précisément le
    // défaut. Elles restent `approved`, donc réclamables plus tard, y compris par l'agent de l'hôte
    // visé via /api/actions/pending. L'aveu part sur la sortie d'erreur ET dans /metrics, où la jauge
    // `plume_host_identity_lisible` porte la cause.
    let (me, identite_lue) =
        identite_pour_reclamation(&cfg(&conf, "PLUME_HOST_LABEL", ""), crate::maintenance::identite_hote());
    // `P10.7-f` (rang 1) — LA LISTE DE TRAVAIL DU RESPONDER EST LUE EN ENTIER, OU LE TOUR EST SAUTÉ EN LE
    // DISANT. Avant : `.map(|x| x.flatten().collect()).unwrap_or_default()` sur la liste des actions
    // APPROUVÉES à réclamer ici — une ligne illisible (cache de schéma périmé rendant « no such table » au
    // PREMIER pas, colonne absente, `target` corrompu) sortait de la liste, et l'action décidée par un
    // analyste n'était JAMAIS exécutée pendant que la boucle se déclarait satisfaite. AUCUN CORPS N'EST
    // SERVI ICI : le geste n'est pas de poser un aveu mais de ne RIEN faire de ce tour et de le compter,
    // par le compteur de balayage aveugle du dépôt (`P10.7-f` lots 106/109 : `sla_multilevel`,
    // `escalate_overdue`, `dispatch_alerts`, `dispatch_notifiers` l'emploient déjà). Une lecture ratée
    // laisse TOUTES les actions en `approved` — rien n'est réclamé, rien n'est clos —, donc le tour
    // suivant relit. RÉSERVE DITE : `respond_run` est une INVOCATION (sous-commande `respond`, un
    // processus par déclenchement de la minuterie), pas une boucle du démon long ; le compteur
    // `TICKS_AVEUGLES` meurt avec le processus et n'atteint pas `/metrics`. C'est la ligne de journal
    // (stderr -> journald) qui est ici l'observable, et le compteur reste posé pour que la forme soit UNE.
    // `P10.21-n` — chaque ligne porte aussi `reclamee`, `commencee_ici` et `deja_dite` (`ACTIONS_A_RECLAMER_ICI`).
    let lues: Vec<(i64, String, String, bool, bool, bool, bool)> = match conn
        .prepare(ACTIONS_A_RECLAMER_ICI)
        .and_then(|mut s| {
            s.query_map(params![me, i64::from(identite_lue), now(), RECLAMATION_PERIMEE_S], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)? != 0, r.get::<_, bool>(4)?, r.get::<_, bool>(5)?, r.get::<_, bool>(6)?))
            })?
                .collect::<rusqlite::Result<Vec<_>>>()
        }) {
        Ok(v) => v,
        Err(e) => {
            crate::metrics::compter_un_tick_aveugle("responder_local", &e.to_string());
            return;
        }
    };
    // `P10.21-n` — UNE RIPOSTE DÉJÀ COMMENCÉE N'EST PAS REJOUÉE, ELLE EST DITE, avant toute validation : une
    // ligne commencée ne prend pas non plus un verdict `blocked` qui effacerait son intention. Seules les lignes
    // que personne n'a réclamées entrent dans la liste de travail. L'identifiant seul part au journal, jamais la
    // cible. Chaque ligne écartée est dite UNE fois : la mention « dite » écrite dans `result` fait taire les
    // passages suivants (toutes les 20 s, sans quoi la même ligne revenait sans fin). Une ligne écartée n'arrête
    // jamais le tour : les suivantes sont examinées.
    let mut pending: Vec<(i64, String, String, bool)> = Vec::with_capacity(lues.len());
    for (id, kind, target, dry, reclamee, commencee_ici, deja_dite) in lues {
        if deja_dite {
            continue;
        }
        if commencee_ici {
            eprintln!("[responder] WARN action {id} NON rejouée : {RIPOSTE_COMMENCEE_SANS_VERDICT}");
            dire_une_seule_fois(&conn, id, SQL_DIRE_UNE_RIPOSTE_COMMENCEE);
            continue;
        }
        if reclamee {
            eprintln!("[responder] action {id} NON exécutée ici : {RIPOSTE_RECLAMEE_PAR_UN_AGENT}");
            dire_une_seule_fois(&conn, id, SQL_DIRE_UNE_RIPOSTE_RECLAMEE);
            continue;
        }
        pending.push((id, kind, target, dry));
    }
    if pending.is_empty() {
        return;
    }
    // nft = infra LINUX seulement : amorcée uniquement sur la plateforme linux (défaut) -> byte-identique
    // pour le chemin historique (platform=="linux" && backend=="nft" == backend=="nft" quand défaut).
    if platform == "linux" && backend == "nft" && pending.iter().any(|(_, k, _, d)| (k == "ban_ip" || k == "unban_ip") && !d) {
        ensure_nft_blocklist();
    }
    for (id, kind, target, dry) in pending {
        if let Err(e) = action_valid(&kind, &target, &db_path) {
            let _ = conn.execute("UPDATE action SET status='blocked', result=?2, done_ts=?3 WHERE id=?1 AND status='approved'", params![id, format!("invalide : {e}"), now()]);
            continue;
        }
        if kind == "stop_service" {
            match &allow {
                // La liste n'a PAS été lue, ou elle porte l'autre politique : le refus NOMME
                // laquelle des deux, au lieu de se déguiser en « ce service n'y est pas ».
                Err(pourquoi) => {
                    let _ = conn.execute("UPDATE action SET status='blocked', result=?2, done_ts=?3 WHERE id=?1 AND status='approved'",
                        params![id, format!("allowlist stop_service INEXPLOITABLE ({chemin_allow}) : {pourquoi}"), now()]);
                    continue;
                }
                Ok(services) if !services.contains(&target) => {
                    let _ = conn.execute("UPDATE action SET status='blocked', result=?2, done_ts=?3 WHERE id=?1 AND status='approved'",
                        params![id, format!("service hors allowlist ({chemin_allow})"), now()]);
                    continue;
                }
                Ok(_) => {}
            }
        }
        // Résolution de la commande native via le descripteur par-plateforme (#20/#21). platform=="linux"
        // (défaut) -> action_command intact (BYTE-IDENTIQUE). Un gabarit invalide/plateforme inconnue ->
        // action `blocked` (jamais d'exécution floue). generic-appliance : gabarit admin PLUME_EXEC_GENERIC_*.
        let generic = generic_template_for(&conf, &kind);
        // `P11.25-a` — la durée du ban est celle de la riposte (`action.ban_ttl_s`, posée par son playbook ; NULL = le
        // défaut), relue pour un `ban_ip` SEULEMENT (seule la voie CrowdSec d'un ban la porte) : une colonne illisible
        // sur une autre riposte ne la retient pas. Non lue : le ban n'est PAS exécuté ce tour-ci, il reste `approved`
        // et le tour suivant la relit — la colonne corrigée suffit à le libérer, sans reprendre son statut. Les
        // ripostes suivantes du tour sont traitées.
        let duree_s = if kind != "ban_ip" {
            NETBAN_ACTION_TTL_S
        } else {
            match duree_de_ban_de_la_riposte(&conn, id) {
                Ok(d) => d,
                Err(e) => {
                    // L'identifiant de la riposte (le seul moyen de savoir laquelle est retenue), jamais la cible.
                    eprintln!("[responder] WARN action {id} NON exécutée ce tour-ci : {}", cause_duree_de_ban_non_lue(&e));
                    continue;
                }
            }
        };
        let (prog, args) = match platform_command_pour_la_duree(&platform, &kind, &target, &backend, &jail, generic.as_deref(), duree_s) {
            Ok(pa) => pa,
            Err(e) => {
                let _ = conn.execute("UPDATE action SET status='blocked', result=?2, done_ts=?3 WHERE id=?1 AND status='approved'", params![id, format!("gabarit plateforme refusé : {e}"), now()]);
                continue;
            }
        };
        // `P11.25-a` — une levée nft (linux) retire AUSSI du set à expiration de l'agent de l'hôte
        // (`blocklist_ttl`) : `None` sur toute autre voie, qui reste à un argv.
        let second = second_retrait_nft(&platform, &kind, &target, &backend);
        if dry {
            let simulee = match &second {
                None => format!("[dry-run] {prog} {}", args.join(" ")),
                Some((prog_2, args_2)) => format!("[dry-run] {prog} {} ; {prog_2} {}", args.join(" "), args_2.join(" ")),
            };
            let _ = conn.execute("UPDATE action SET status='dryrun', result=?2, done_ts=?3 WHERE id=?1 AND status='approved'", params![id, simulee, now()]);
            continue;
        }
        // `P10.21-n` — L'INTENTION AVANT L'EFFET. Avant, rien n'était écrit avant l'exécution : un processus
        // arrêté entre la commande et la clôture, ou une clôture refusée, laissait la riposte `approved` et le
        // passage suivant la ré-exécutait (second `cscli decisions add`, levée ou `kill` rejoués sur une cible
        // qui a pu changer). L'intention est écrite d'abord ; non écrite ou non prise, rien n'est exécuté ce
        // tour-ci — le démon a sa base sous la main, il ne joue pas sans trace.
        match ecrire_l_intention_du_responder(&conn, id, &me, identite_lue, now()) {
            IntentionDuResponder::Ecrite => {}
            IntentionDuResponder::NonPrise => {
                eprintln!("[responder] action {id} NON exécutée ce tour-ci : {INTENTION_NON_PRISE}");
                continue;
            }
            IntentionDuResponder::NonEcrite(cause) => {
                eprintln!("[responder] WARN action {id} NON exécutée ce tour-ci : {INTENTION_NON_ECRITE} ({cause})");
                continue;
            }
        }
        let (status, result) = match &second {
            None => {
                let (reussi, texte) = executer_pour_le_responder(&prog, &args);
                (if reussi { "done" } else { "failed" }, texte.chars().take(500).collect::<String>())
            }
            Some(s) => levee_nft_a_deux_sets((prog.as_str(), args.as_slice()), s),
        };
        // `P10.20-w` — L'ÉCRITURE DU VERDICT EST COMPTÉE, ET SON ÉCHEC NE SE DÉGUISE PLUS EN
        // « quelqu'un a tranché avant moi ». `unwrap_or(0)` rendait `0` sur une base qui n'avait RIEN
        // pris, et le bloc ci-dessous — écrit pour le cas où un agent a répondu entre la sélection et
        // l'exécution — relisait le statut, le trouvait INCHANGÉ (`approved`, puisque rien n'avait été
        // écrit) et posait au registre tamper-evident « verdict `approved` déjà posé, conservé ». La
        // trace non purgeable attribuait donc à un AUTRE acteur un verdict que personne n'avait rendu,
        // sur une action que ce responder venait pourtant d'exécuter pour de vrai.
        let cloture = clore_une_action_approuvee(&conn, id, status, &result);
        if let ClotureDeRiposte::NonEcrite(cause) = &cloture {
            // LE REFUS EST NOMMÉ AVANT TOUT FAIT : aucun miroir `net_ban` n'est touché sur ce tour (le
            // `continue` ci-dessous), et la ligne du registre porte son PROPRE genre — elle dit ce qui
            // n'a pas eu lieu, elle n'affirme pas une clôture. L'action reste `approved` et porte l'intention
            // (`P10.21-n`) : passé le délai de réclamation, un passage suivant la trouve commencée et la DIT sans
            // la rejouer ; l'effet système, lui, a déjà eu lieu et c'est écrit tel quel.
            let maillon = ledger_append(
                &conn,
                "action.exec.verdict-non-ecrit",
                &format!("{kind} {target} : {CAUSE_VERDICT_NON_ECRIT} ({cause}) ; ce responder avait obtenu `{status}` ({result})"),
            );
            eprintln!("[responder] action {id} : {CAUSE_VERDICT_NON_ECRIT} ({cause})");
            // `P10.31-u` — ce maillon est la SEULE trace d'un effet système dont la clôture manque : manquant,
            // il se dit aussi (identifiant de l'action, jamais la cible).
            if let Some(manque) = maillon.cause_de_non_inscription() {
                eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("responder", &format!("action {id} exécutée, verdict NON écrit"), "action.exec.verdict-non-ecrit", manque));
            }
            continue;
        }
        if matches!(cloture, ClotureDeRiposte::VerdictDejaPose) {
            // `P4.7-f` — un verdict PLUS INFORMÉ est déjà posé (l'agent, qui lit la liste d'épargne, a répondu
            // entre la sélection et l'exécution) : il est CONSERVÉ, et le journal dit ce que ce responder
            // a obtenu de son côté au lieu de le faire passer pour le verdict du dossier.
            //
            // `P10.20-q` — ET LE VERDICT CONSERVÉ N'EST PLUS FABRIQUÉ. Le repli `unwrap_or_default()`
            // rendait `""` : la ligne du registre tamper-evident disait « verdict `` déjà posé,
            // conservé » aussi bien quand la ligne avait disparu que quand elle n'avait PAS ÉTÉ LUE,
            // et aucune relecture ne pouvait plus recouper ce verdict vide. Trois issues, distinguées
            // à l'écrit, et l'échec porte son propre `kind` pour être filtrable.
            // `P10.31-u` — le troisième terme est ce que dit la ligne de journal si le maillon manque : chaque
            // issue dit ce qui s'est passé, une ligne disparue ou une relecture ratée n'est pas un verdict conservé.
            let (kind_de_registre, dit, geste_du_journal) = match verdict_conserve_relu(&conn, id) {
                VerdictConserve::Lu(v) => ("action.exec.verdict-conserve", format!("verdict `{v}` déjà posé, conservé"), "verdict d'un autre acteur conservé"),
                VerdictConserve::LigneDisparue => (
                    "action.exec.verdict-conserve",
                    "la ligne a DISPARU de la table entre la clôture et sa relecture — aucun verdict à conserver".to_string(),
                    "ligne d'action disparue avant la relecture du verdict",
                ),
                VerdictConserve::NonRelu(e) => (
                    "action.exec.verdict-non-relu",
                    format!("verdict conservé NON RELU ({e}) — cette trace ne dit PAS lequel a été conservé"),
                    "verdict conservé NON relu",
                ),
            };
            let maillon = ledger_append(&conn, kind_de_registre, &format!("{kind} {target} : {dit} ; ce responder avait obtenu `{status}` ({result})"));
            if let Some(manque) = maillon.cause_de_non_inscription() {
                eprintln!("{}", ligne_d_un_maillon_de_riposte_manquant("responder", &format!("action {id} exécutée, {geste_du_journal}"), kind_de_registre, manque));
            }
            continue;
        }
        // `P10.20-v` — LE RESPONDER N'A NI RÉPONSE À SERVIR NI BILAN DE TICK À TENIR : sa seule
        // consommation possible de l'issue est un aveu à SON site, et il porte ce que la primitive
        // ne peut pas porter — l'action visée. L'aveu de la primitive ne dit que le `kind`, parce
        // que le `detail` nomme une cible ; ici le seul identifiant sort, pas l'adresse.
        let maillon = ledger_append(&conn, "action.exec", &format!("{kind} {target} -> {status}"));
        if let Some(cause) = maillon.cause_de_non_inscription() {
            eprintln!("[responder] WARN action {id} exécutée : le registre n'a PAS pris son verdict ({cause})");
        }
        // BAN NATIF PLUME (chantier ② Phase 1) : le miroir HTTP `net_ban` d'une riposte d'adresse
        // exécutée, et l'aveu de sa levée (`miroir_http_du_responder`).
        if let Some(aveu) = miroir_http_du_responder(&conn, id, &kind, &target, status, dry) {
            eprintln!("{aveu}");
        }
    }
}
