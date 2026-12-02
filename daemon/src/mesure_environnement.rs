//! `S32` — UNE MESURE QUI ÉCHOUE NE REND PAS LA VALEUR LA PLUS RASSURANTE.
//!
//! LE DÉFAUT QUE CE MODULE FERME. Deux lectures d'environnement publiaient un ZÉRO quand leur source
//! n'était pas lisible : le couple temps processeur / mémoire résidente du processus (`unwrap_or((0.0,
//! 0))` sur `/proc/self`) et la profondeur de la file d'ingest (`Err(_) => 0` sur le répertoire de
//! spool). Une file vide et une file qu'on ne sait pas lire sont deux faits OPPOSÉS ; les confondre
//! transforme une panne d'observabilité en bonne nouvelle. Le zéro est en outre la valeur la plus
//! calme de chacune de ces séries : un tableau de bord qui les regarde voit « rien à signaler »
//! précisément quand la mesure a disparu, et l'absence de signal s'y lit comme un bon signal.
//!
//! LA FORME EST CELLE DE `S28` (`sqlite_plafond`), et ce n'est pas une coïncidence de style : c'est la
//! même figure, donc le même remède. Trois pièces, dans cet ordre :
//!   1. UN TYPE À PLUSIEURS CAS. `Mesure<T>` n'a pas de valeur par défaut : soit la mesure a été LUE,
//!      soit elle est ILLISIBLE et porte alors une CAUSE. Le `match` est exhaustif, donc « je ne sais
//!      pas » ne peut pas se ranger silencieusement du côté « tout va bien ».
//!   2. DES FONCTIONS PARAMÉTRÉES SUR LEURS CHEMINS ET SUR LES CONSTANTES DE L'HÔTE. Aucune des
//!      fonctions de lecture ne nomme `/proc` ni ne lit `sysconf` : la racine, la fréquence
//!      d'horloge et la taille de page arrivent en argument. Une suite de tests peut donc fabriquer
//!      chaque forme dans un temporaire possédé et obtenir le MÊME verdict sur n'importe quelle
//!      machine — y compris une machine sans `/proc`, ou une machine dont `/proc` répond
//!      parfaitement (c'est ce second témoin qui interdit qu'une fonction rendant TOUJOURS
//!      « illisible » passe pour correcte).
//!   3. UN MOT STABLE DANS LA SORTIE. `verdict()` rend `lu` ou `illisible`, et `cause()` rend une clé
//!      d'un ensemble FERMÉ. Ces mots sont un contrat de supervision : les renommer casse ce qui les
//!      observe.
//!
//! CE QUE LE CONSOMMATEUR VOIT, ET POURQUOI CE CHOIX-LÀ. La règle appliquée est : une mesure qu'on ne
//! sait pas prendre n'est JAMAIS publiée comme un nombre. Elle disparaît de la série, et un indicateur
//! de LISIBILITÉ prend sa place. Les deux ensemble, parce qu'aucun des deux seul ne suffit :
//!   * l'ABSENCE seule est honnête pour Prometheus (une série absente y est un premier concept, et ce
//!     dépôt s'en sert déjà — l'âge d'un exercice de restauration jamais fait est ABSENT plutôt que
//!     zéro, « publier 0 dirait restauré à l'instant ») ; mais elle ne distingue pas « la lecture a
//!     échoué » de « le scrape n'a pas eu lieu », et elle ne dit pas POURQUOI ;
//!   * l'INDICATEUR seul laisserait la série numérique à zéro, c'est-à-dire le défaut lui-même.
//! Donc : série numérique ABSENTE + jauge `…_lisible` à 0 portant la cause en étiquette. C'est
//! exactement la forme déjà retenue pour la ventilation de la base (`plume_db_ventilation_ok{cause=…}`).
//!
//! CARDINALITÉ, ET SON PIRE CAS. L'étiquette `cause` ne prend ses valeurs que dans `CAUSES` — six
//! clés, fermées, vérifiées par un test. Chaque série `…_lisible` vaut donc AU PLUS 6 séries de
//! sortie, et une seule à la fois puisque les cas sont exclusifs (la valeur précédente disparaît du
//! scrape suivant). Le détail libre — message d'erreur du système, chemin tenté — ne part JAMAIS en
//! étiquette : il n'a aucune borne. Il vit dans le JSON du panneau, où il est lu par un humain.
use crate::*;

/// LA CAUSE QUAND IL N'Y EN A PAS. Une étiquette toujours présente (plutôt qu'absente sur succès)
/// garde une forme de série UNIQUE : un `by cause` n'a pas de trou à expliquer.
pub(crate) const CAUSE_AUCUNE: &str = "aucune";
/// La source n'existe pas. Cas de la file d'ingest dont le répertoire a disparu, et du conteneur qui
/// masque `/proc`. C'est le cas qui se lisait « file vide ».
pub(crate) const CAUSE_SOURCE_ABSENTE: &str = "source_absente";
/// La source existe mais son accès est refusé. Distinct de l'absence : la première se répare en
/// recréant un répertoire, la seconde en corrigeant des droits ou un profil de confinement.
pub(crate) const CAUSE_SOURCE_REFUSEE: &str = "source_refusee";
/// La source existe, l'accès est permis, la lecture échoue quand même (E/S, système de fichiers
/// démonté sous les pieds du processus, entrée de répertoire illisible en cours de parcours).
pub(crate) const CAUSE_SOURCE_ILLISIBLE: &str = "source_illisible";
/// La source a été LUE mais sa forme n'est pas comprise. `S28` a montré que ce cas se perd le plus
/// facilement : un fichier présent dont le format a changé était ignoré en silence, et l'appelant
/// concluait comme si rien n'avait été trouvé. Il porte donc une clé à lui.
pub(crate) const CAUSE_FORME_INCONNUE: &str = "forme_inconnue";

/// L'ENSEMBLE FERMÉ DES CAUSES — c'est LUI qui borne la cardinalité de toutes les séries `…_lisible`.
/// Une cause ajoutée sans passer par cette table est invisible du test qui compte, ce qui est
/// exactement la raison d'écrire la table. `P10.31-j` — la sixième, `bilan_de_tick::CAUSE_TRANSACTION_ORPHELINE`, est
/// celle d'un tick de fond rendu aveugle par une transaction orpheline sur l'écrivain (écrite à côté de ses
/// constructeurs, qui sont seuls à la publier).
pub(crate) const CAUSES: [&str; 6] = [
    CAUSE_AUCUNE,
    CAUSE_SOURCE_ABSENTE,
    CAUSE_SOURCE_REFUSEE,
    CAUSE_SOURCE_ILLISIBLE,
    CAUSE_FORME_INCONNUE,
    crate::bilan_de_tick::CAUSE_TRANSACTION_ORPHELINE,
];

/// CE QU'UNE LECTURE D'ENVIRONNEMENT PEUT VALOIR. Deux cas, exclusifs, et AUCUNE valeur par défaut :
/// il n'existe pas de constructeur qui rende un zéro faute de savoir. C'est la propriété que le type
/// tient et qu'un `Option<T>` déplié par `unwrap_or(0)` ne tenait pas.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Mesure<T> {
    /// La source a été lue et comprise. La valeur peut parfaitement être zéro — et c'est alors un
    /// VRAI zéro, ce que le consommateur doit pouvoir distinguer du cas suivant.
    Lue(T),
    /// La source n'a pas pu être lue, ou pas comprise. `cause` est une clé stable et bornée,
    /// publiable en étiquette ; `detail` est du texte libre pour un lecteur humain, JAMAIS une
    /// étiquette (il porte des chemins et des messages système : aucune borne de cardinalité).
    Illisible { cause: &'static str, detail: String },
}

/// LE MOT DE VERDICT quand la mesure a été prise. Stable, sans espace : c'est LUI le signal côté
/// consommateur, comme les quatre mots de `S28`. Le renommer casse ce qui l'observe.
pub(crate) const VERDICT_LU: &str = "lu";
/// LE MOT DE VERDICT quand la source n'est pas lisible. Ce mot est la seule chose qui sépare « la file
/// est vide » de « je ne sais pas lire la file ».
pub(crate) const VERDICT_ILLISIBLE: &str = "illisible";

impl<T> Mesure<T> {
    /// LE MOT DE VERDICT — stable, un par cas. La bascule d'une mesure prise à une mesure perdue
    /// change ce mot, donc une supervision qui l'observe la VOIT.
    pub(crate) fn verdict(&self) -> &'static str {
        match self {
            Mesure::Lue(_) => VERDICT_LU,
            Mesure::Illisible { .. } => VERDICT_ILLISIBLE,
        }
    }

    /// La cause, en clé d'étiquette. `CAUSE_AUCUNE` quand la mesure a été prise.
    pub(crate) fn cause(&self) -> &'static str {
        match self {
            Mesure::Lue(_) => CAUSE_AUCUNE,
            Mesure::Illisible { cause, .. } => cause,
        }
    }

    /// La valeur, si et seulement si elle a été lue. Le SEUL chemin vers un nombre publiable — il n'en
    /// existe pas d'autre, et c'est ce qui empêche un appelant de retomber sur un zéro par défaut.
    pub(crate) fn valeur(&self) -> Option<&T> {
        match self {
            Mesure::Lue(v) => Some(v),
            Mesure::Illisible { .. } => None,
        }
    }

    /// Le détail libre — pour le panneau et le journal, JAMAIS pour une étiquette (il porte des
    /// chemins et des messages système : aucune borne de cardinalité).
    pub(crate) fn detail(&self) -> Option<&str> {
        match self {
            Mesure::Lue(_) => None,
            Mesure::Illisible { detail, .. } => Some(detail),
        }
    }

    /// LE VERDICT ET SA CAUSE, POSÉS À CÔTÉ D'UNE VALEUR QUI N'EST ÉCRITE QUE SI ELLE A ÉTÉ LUE.
    /// Un seul auteur pour cette convention de nommage : `<cle>`, `<cle>_verdict`, `<cle>_cause`,
    /// `<cle>_detail`. Un consommateur qui trouve `<cle>` absente sait où lire pourquoi.
    pub(crate) fn poser_dans(&self, objet: &mut serde_json::Map<String, Value>, cle: &str)
    where
        T: Copy + Into<Value>,
    {
        if let Some(v) = self.valeur() {
            objet.insert(cle.to_string(), (*v).into());
        }
        objet.insert(format!("{cle}_verdict"), json!(self.verdict()));
        objet.insert(format!("{cle}_cause"), json!(self.cause()));
        if let Some(d) = self.detail() {
            objet.insert(format!("{cle}_detail"), json!(d));
        }
    }
}

impl<T> Mesure<T> {
    /// LE VERDICT ET SA CAUSE, SANS LA VALEUR — pour une mesure dont la valeur n'a pas sa place dans
    /// une sortie de supervision. L'identité de l'hôte en est le cas : ce n'est pas un nombre, et la
    /// porter en étiquette ferait de CHAQUE machine une série de plus. Ce qu'un exploitant doit voir
    /// ici, c'est que la lecture a échoué et pourquoi ; le nom lui-même, il le connaît.
    pub(crate) fn poser_verdict_dans(&self, objet: &mut serde_json::Map<String, Value>, cle: &str) {
        objet.insert(format!("{cle}_verdict"), json!(self.verdict()));
        objet.insert(format!("{cle}_cause"), json!(self.cause()));
        if let Some(d) = self.detail() {
            objet.insert(format!("{cle}_detail"), json!(d));
        }
    }
}

/// L'INDICATEUR DE LISIBILITÉ, en Prometheus : une jauge 1/0 étiquetée par la cause. Publiée dans les
/// DEUX cas — une jauge qui n'apparaîtrait qu'en panne serait elle-même absente quand tout va bien, et
/// on ne saurait pas la distinguer d'un scrape manqué.
///
/// DÉRIVÉE DU MOT DE VERDICT et non recalculée : la valeur de la jauge et le champ JSON ne peuvent pas
/// diverger, puisqu'ils viennent de la même chaîne. Tout ce qui n'est pas `lu` vaut 0 — un verdict
/// ajouté demain est donc bruyant par défaut, jamais rangé du bon côté par inadvertance.
pub(crate) fn exposition_prom_lisible(nom: &str, quoi: &str, verdict: &str, cause: &str) -> String {
    // LA BORNE DE CARDINALITÉ EST TENUE ICI, pas seulement écrite : une cause hors de l'ensemble fermé
    // ferait de l'étiquette une surface libre, et c'est ainsi qu'une série de supervision explose. En
    // production le contrôle s'efface (aucun coût par relevé) ; en développement et dans la suite, il
    // fait tomber le premier site qui inventerait une clé.
    debug_assert!(CAUSES.contains(&cause), "cause hors de l'ensemble fermé — cardinalité non bornée : {cause:?}");
    format!(
        "# HELP {nom} 1 si {quoi} a été LUE, 0 si sa source n'est pas lisible (cause en étiquette ; la \
         série de valeur est alors ABSENTE, jamais zéro)\n# TYPE {nom} gauge\n{nom}{{cause=\"{cause}\"}} {}\n",
        u8::from(verdict == VERDICT_LU),
    )
}

/// LA CAUSE, DÉRIVÉE DE L'ERREUR SYSTÈME — un seul auteur pour cette traduction. Chaque site de
/// lecture qui l'appelle hérite du même vocabulaire, et un site suivant n'a pas à réinventer ses
/// propres clés (c'est ainsi que la cardinalité reste bornée sans que personne n'y pense).
pub(crate) fn cause_io(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::NotFound => CAUSE_SOURCE_ABSENTE,
        std::io::ErrorKind::PermissionDenied => CAUSE_SOURCE_REFUSEE,
        _ => CAUSE_SOURCE_ILLISIBLE,
    }
}

/// Lit un fichier et rend `Mesure::Illisible` NOMMÉE en cas d'échec — avec le chemin tenté, parce
/// qu'un aveu sans le chemin ne se répare pas.
fn texte<T>(chemin: &std::path::Path) -> Result<String, Mesure<T>> {
    std::fs::read_to_string(chemin).map_err(|e| Mesure::Illisible {
        cause: cause_io(&e),
        detail: format!("{} : {e}", chemin.display()),
    })
}

// =================================================================================================
// LE COUPLE TEMPS PROCESSEUR / MÉMOIRE RÉSIDENTE DU PROCESSUS
// =================================================================================================

/// PURE — le décodage seul, sans aucun accès au système de fichiers ni à `sysconf`. La fréquence
/// d'horloge et la taille de page arrivent en argument : deux constantes de l'hôte qui, laissées
/// implicites, rendraient le résultat dépendant de la machine qui exécute la suite.
///
/// `stat` : la forme de `/proc/<pid>/stat`. Le champ `comm` (2e) peut contenir des espaces ET des
/// parenthèses — le décodage repart donc APRÈS la DERNIÈRE `)`, jamais après la première.
/// `statm` : la forme de `/proc/<pid>/statm`, dont le 2e champ est le nombre de pages résidentes.
///
/// Toute forme non reconnue rend `CAUSE_FORME_INCONNUE` et NON un zéro : un `/proc` dont le format
/// changerait doit se voir, pas se lire « processus au repos ».
pub(crate) fn cpu_rss_depuis_textes(stat: &str, statm: &str, hz: f64, taille_page: u64) -> Mesure<(f64, u64)> {
    let inconnue = |quoi: &str| Mesure::Illisible { cause: CAUSE_FORME_INCONNUE, detail: quoi.to_string() };
    let Some(fin_comm) = stat.rfind(')') else {
        return inconnue("stat : aucune parenthèse fermante (champ `comm` absent)");
    };
    let champs: Vec<&str> = stat[fin_comm + 1..].split_whitespace().collect();
    // Après la `)` : index 0 = state (champ 3). utime = champ 14 -> index 11 ; stime = champ 15 -> index 12.
    let (Some(u), Some(s)) = (champs.get(11), champs.get(12)) else {
        return inconnue("stat : moins de 15 champs après `comm` (utime/stime absents)");
    };
    let (Ok(utime), Ok(stime)) = (u.parse::<u64>(), s.parse::<u64>()) else {
        return inconnue("stat : utime/stime non numériques");
    };
    if hz <= 0.0 {
        return inconnue("fréquence d'horloge nulle ou négative : le temps processeur serait inventé");
    }
    let Some(pages) = statm.split_whitespace().nth(1) else {
        return inconnue("statm : moins de 2 champs (pages résidentes absentes)");
    };
    let Ok(pages) = pages.parse::<u64>() else {
        return inconnue("statm : pages résidentes non numériques");
    };
    Mesure::Lue(((utime + stime) as f64 / hz, pages.saturating_mul(taille_page)))
}

/// PARAMÉTRÉE SUR SA RACINE — c'est ce qui la rend exerçable. `racine_proc` est `/proc` en
/// production ; une suite de tests lui présente une arborescence fabriquée dans un temporaire
/// possédé, et joue chaque forme sans dépendre de l'hôte.
pub(crate) fn cpu_rss_depuis(racine_proc: &std::path::Path, hz: f64, taille_page: u64) -> Mesure<(f64, u64)> {
    let stat = match texte(&racine_proc.join("self").join("stat")) {
        Ok(t) => t,
        Err(m) => return m,
    };
    let statm = match texte(&racine_proc.join("self").join("statm")) {
        Ok(t) => t,
        Err(m) => return m,
    };
    cpu_rss_depuis_textes(&stat, &statm, hz, taille_page)
}

/// Les valeurs RÉELLES. Le seul endroit du module qui nomme `/proc` et interroge `sysconf` — tout le
/// reste travaille sur des paramètres, donc s'exerce.
pub(crate) fn cpu_rss() -> Mesure<(f64, u64)> {
    // SÛRETÉ : `sysconf` ne lit qu'une constante du système et n'écrit rien. Même forme que l'appel
    // déjà présent dans `vieillissement_serie` pour `clock_gettime`.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    // Une constante système non renseignée n'est pas remplacée par une valeur d'usage : elle est
    // passée telle quelle, et le décodage la refuse en nommant `forme_inconnue`. Inventer 100 Hz ou
    // 4 Kio ici reviendrait à publier un temps processeur et un RSS calculés sur une supposition.
    cpu_rss_depuis(std::path::Path::new("/proc"), hz as f64, page.max(0) as u64)
}

// =================================================================================================
// LA PROFONDEUR DE LA FILE D'INGEST
// =================================================================================================

/// Une entrée de spool compte-t-elle dans la profondeur de file ? PURE, et dérivée du même prédicat
/// que le consommateur du spool : fichiers `.json`/`.ndjson`, jamais un temporaire (préfixe `.`).
pub(crate) fn entree_de_spool_comptee(nom: &str) -> bool {
    !nom.starts_with('.') && (nom.ends_with(".json") || nom.ends_with(".ndjson"))
}

/// PROFONDEUR DE LA FILE D'INGEST — paramétrée sur le répertoire, donc exerçable dans les deux sens :
/// un répertoire fabriqué et VIDE rend `Lue(0)` (un vrai zéro), un répertoire absent rend
/// `Illisible{source_absente}`. C'est cette distinction qui manquait : un répertoire disparu se
/// lisait « aucun retard d'ingest ».
///
/// UN PARCOURS INTERROMPU N'EST PAS UN PARCOURS COMPLET. Une entrée illisible en cours de route était
/// jusqu'ici sautée en silence (`flatten()`), ce qui rend un compte PLUS PETIT que la réalité —
/// c'est-à-dire, encore une fois, la valeur la plus rassurante. Le compte partiel est donc refusé.
pub(crate) fn profondeur_file_depuis(spool: &std::path::Path) -> Mesure<u64> {
    let entrees = match std::fs::read_dir(spool) {
        Ok(e) => e,
        Err(e) => {
            return Mesure::Illisible { cause: cause_io(&e), detail: format!("{} : {e}", spool.display()) }
        }
    };
    let mut n = 0u64;
    for entree in entrees {
        match entree {
            Ok(e) => {
                if entree_de_spool_comptee(&e.file_name().to_string_lossy()) {
                    n += 1;
                }
            }
            Err(e) => {
                return Mesure::Illisible {
                    cause: cause_io(&e),
                    detail: format!("{} : parcours interrompu ({e}) — un compte partiel serait plus petit que la file réelle", spool.display()),
                }
            }
        }
    }
    Mesure::Lue(n)
}

/// PROFONDEUR DE LA QUARANTAINE D'INGEST — les lots que le dépôt durable a ÉCARTÉS et que plus rien
/// ne regarde. `P4.1-v`, mesuré le 2026-09-03 pendant une panne réelle : 760 lots, dont un qui y
/// dormait depuis vingt-neuf jours, sans qu'aucune surface ne les ait jamais nommés.
///
/// LA DIFFÉRENCE AVEC `profondeur_file_depuis` EST DÉLIBÉRÉE ET C'EST LA SEULE. Un répertoire de
/// quarantaine ABSENT est un VRAI ZÉRO : il n'est créé qu'au premier écart, donc son absence dit
/// exactement « rien n'a jamais été écarté ». Là où un spool disparu est une CÉCITÉ (la voie
/// d'ingest pourrait être morte sans que rien ne le dise), ici l'absence est une information
/// complète. Un répertoire qui EXISTE mais ne se lit pas reste `Illisible`, et un parcours
/// interrompu aussi — un compte partiel serait plus petit que la réalité, donc plus rassurant.
pub(crate) fn profondeur_quarantaine_depuis(qdir: &std::path::Path) -> Mesure<u64> {
    // L'ABSENCE EST UNE RÉPONSE, ELLE SE CONSTATE AVANT DE LIRE. Le répertoire n'est créé qu'au
    // premier écart : « il n'existe pas » DIT « rien n'a jamais été écarté ». Ce zéro ne doit
    // JAMAIS sortir d'une branche d'erreur — un `Err(..) => Lue(0)` est indiscernable d'un échec
    // maquillé en mesure, et c'est exactement ce que ce dépôt refuse. `try_exists` sépare les trois
    // cas là où `exists` en confond deux : absent (zéro vrai), présent (on lit), NON DÉCIDABLE
    // (droits refusés sur le parent) — et ce dernier ne conclut pas.
    match qdir.try_exists() {
        Ok(false) => return Mesure::Lue(0),
        Ok(true) => {}
        Err(e) => {
            return Mesure::Illisible {
                cause: cause_io(&e),
                detail: format!("{} : existence non décidable ({e})", qdir.display()),
            }
        }
    }
    let entrees = match std::fs::read_dir(qdir) {
        Ok(e) => e,
        Err(e) => {
            return Mesure::Illisible { cause: cause_io(&e), detail: format!("{} : {e}", qdir.display()) }
        }
    };
    let mut n = 0u64;
    for entree in entrees {
        match entree {
            Ok(e) => {
                if entree_de_spool_comptee(&e.file_name().to_string_lossy()) {
                    n += 1;
                }
            }
            Err(e) => {
                return Mesure::Illisible {
                    cause: cause_io(&e),
                    detail: format!(
                        "{} : parcours interrompu ({e}) — un compte partiel serait plus petit que la quarantaine réelle",
                        qdir.display()
                    ),
                }
            }
        }
    }
    Mesure::Lue(n)
}

// =================================================================================================
// LES ENTRÉES NOMMÉES D'UN RÉPERTOIRE — `S29`, l'allégation d'hôte mesurée au lieu d'être écrite
// =================================================================================================

/// LES NOMS QUI SUBSISTENT DANS UN RÉPERTOIRE, hors ceux que l'appelant possède — paramétrée sur le
/// répertoire, donc exerçable dans les deux sens : un répertoire fabriqué et VIDE rend `Lue([])` (un
/// vrai zéro), un répertoire absent ou refusé rend `Illisible` avec sa cause, et n'est JAMAIS lu comme
/// « rien n'y subsiste ».
///
/// POURQUOI ELLE EXISTE. Le déversement des tris repose sur une propriété que seul l'HÔTE rend vraie :
/// « SQLite délie son fichier temporaire aussitôt après l'avoir ouvert, donc il n'a aucun nom dans
/// l'arborescence et disparaît à la fermeture, y compris si le processus meurt ». Aucune garde de source
/// ne peut la tenir — le faiseur de vérité est le moteur vendoré ET le noyau — et si elle cessait d'être
/// vraie, des VALEURS D'ÉVÉNEMENT EN CLAIR resteraient sous un nom dans un répertoire que personne
/// n'ouvre : le système continuerait, la bannière dirait « activé vers … », rien ne rougirait. C'est le
/// rang de silence qui justifie une mesure. Or la propriété a un OBSERVABLE exact : si elle tient, le
/// répertoire de déversement ne contient JAMAIS de nom au démarrage (rien d'autre n'y écrit, `0700`,
/// dédié). Un nom qui subsiste est donc la preuve qu'elle a lâché au moins une fois — un processus tombé
/// entre l'ouverture et le déliage, ou un moteur qui ne délie plus.
///
/// UN PARCOURS INTERROMPU N'EST PAS UN PARCOURS COMPLET (même doctrine que `profondeur_file_depuis`) :
/// une entrée illisible en cours de route rendrait un compte PLUS PETIT que la réalité, c'est-à-dire la
/// valeur la plus rassurante ; le compte partiel est refusé.
pub(crate) fn entrees_nommees_depuis(dir: &std::path::Path, ignorer: &[&str]) -> Mesure<Vec<String>> {
    let entrees = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => return Mesure::Illisible { cause: cause_io(&e), detail: format!("{} : {e}", dir.display()) },
    };
    let mut noms = Vec::new();
    for entree in entrees {
        match entree {
            Ok(e) => {
                let nom = e.file_name().to_string_lossy().into_owned();
                if !ignorer.contains(&nom.as_str()) {
                    noms.push(nom);
                }
            }
            Err(e) => {
                return Mesure::Illisible {
                    cause: cause_io(&e),
                    detail: format!("{} : parcours interrompu ({e}) — un compte partiel serait plus petit que ce qui subsiste", dir.display()),
                }
            }
        }
    }
    noms.sort();
    Mesure::Lue(noms)
}

// =================================================================================================
// LA TAILLE DE LA BASE
// =================================================================================================

/// TAILLE DE LA BASE (fichier principal + journal d'écriture), en octets. `stat` seulement, jamais un
/// `COUNT(*)`.
///
/// L'ASYMÉTRIE ENTRE LES DEUX FICHIERS EST DÉLIBÉRÉE, et c'est tout le contenu de cette fonction :
///   * le fichier PRINCIPAL introuvable est une ANOMALIE — la base est ouverte, son fichier devrait
///     exister. Rendre zéro annoncerait une base vide au moment où elle est en fait injoignable.
///   * le journal d'écriture ABSENT est un VRAI ZÉRO : hors mode WAL, ou après un checkpoint qui l'a
///     retiré, il n'y a légitimement aucun octet de journal. Le confondre avec une panne ferait
///     disparaître la taille de la base pour un état parfaitement normal — l'erreur symétrique.
///   * toute AUTRE erreur sur le journal (droits, E/S) reste une panne de mesure.
/// Chemin vide (aucune base configurée) : pas une mesure ratée, une absence de sujet -> `Lue(0)`.
pub(crate) fn taille_base_depuis(chemin: &std::path::Path) -> Mesure<u64> {
    if chemin.as_os_str().is_empty() {
        return Mesure::Lue(0);
    }
    let principal = match std::fs::metadata(chemin) {
        Ok(m) => m.len(),
        Err(e) => {
            return Mesure::Illisible { cause: cause_io(&e), detail: format!("{} : {e}", chemin.display()) }
        }
    };
    let journal = std::path::PathBuf::from(format!("{}-wal", chemin.display()));
    let journal = match std::fs::metadata(&journal) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => {
            return Mesure::Illisible { cause: cause_io(&e), detail: format!("{} : {e}", journal.display()) }
        }
    };
    Mesure::Lue(principal + journal)
}

// =================================================================================================
// L'IDENTITÉ DE L'HÔTE — `S33`
// =================================================================================================

/// L'IDENTITÉ DE CET HÔTE, LUE OU AVOUÉE — jamais inventée.
///
/// POURQUOI CETTE LECTURE-LÀ EST À PART. Les autres mesures de ce module nourrissent une SÉRIE : une
/// valeur perdue y est un trou. Celle-ci décide d'une ACTION — c'est elle qui dit quelles actions de
/// réponse approuvées (bannir une adresse, arrêter un service) s'exécutent LOCALEMENT, par
/// `host IS NULL OR host = '' OR host = <cette identité>`. Le repli d'origine rendait `localhost`
/// quand la source n'était pas lisible, et un nom d'hôte plausible ment mieux qu'un zéro :
///   * les actions ciblant le VRAI nom de cette machine restaient `approved` indéfiniment — une
///     réponse décidée par un analyste ne s'exécutait jamais, et rien ne le comptait ;
///   * les actions ciblant une AUTRE machine réellement nommée `localhost` s'exécutaient ICI. Une
///     action appliquée au mauvais hôte n'est pas un manque de signal, c'est un incident.
///
/// PARAMÉTRÉE SUR SES DEUX SOURCES — le fichier ET la variable d'environnement arrivent en argument.
/// Une suite de tests exerce donc les quatre combinaisons sans dépendre du nom de la machine qui
/// l'exécute, ce qu'une fonction lisant `/etc/hostname` en dur n'aurait su faire dans aucun cas.
///
/// LA PRÉCÉDENCE EST CELLE D'AVANT, à la lettre : le fichier d'abord, la variable ensuite. Ce qui
/// change est le TROISIÈME cas — il n'y a plus de troisième valeur, il y a un aveu.
///
/// UN FICHIER PRÉSENT MAIS VIDE N'EST PAS UNE IDENTITÉ. Il est lu, il est compris, et ce qu'il porte
/// n'est pas un nom d'hôte : c'est `forme_inconnue`, pas `source_absente`. La distinction n'est pas
/// cosmétique — la première se répare en écrivant le fichier, la seconde en le créant.
pub(crate) fn identite_hote_depuis(chemin: &std::path::Path, variable: Option<&str>) -> Mesure<String> {
    let (contenu, echec_fichier) = match std::fs::read_to_string(chemin) {
        Ok(t) => (t.trim().to_string(), None),
        Err(e) => (String::new(), Some((cause_io(&e), format!("{} : {e}", chemin.display())))),
    };
    if !contenu.is_empty() {
        return Mesure::Lue(contenu);
    }
    if let Some(v) = variable.map(str::trim).filter(|v| !v.is_empty()) {
        return Mesure::Lue(v.to_string());
    }
    match echec_fichier {
        Some((cause, detail)) => Mesure::Illisible {
            cause,
            detail: format!("{detail} ; et aucune variable d'environnement de repli renseignée"),
        },
        None => Mesure::Illisible {
            cause: CAUSE_FORME_INCONNUE,
            detail: format!(
                "{} : lu, mais ne porte aucun nom d'hôte (vide ou blancs) ; et aucune variable \
                 d'environnement de repli renseignée",
                chemin.display()
            ),
        },
    }
}
