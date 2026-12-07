//! cold_store::backup — TIER FROID 2-TIER BACKUP (#18) : PLANIFICATEUR d'escrow INCRÉMENTAL des jours-files SCELLÉS.
//!
//! MODÈLE : un jour-file cold est DÉJÀ zstd + chiffré age (AEAD) + IMMUABLE dès qu'il porte un seal. Le backup cold
//! n'est donc PAS un re-dump : c'est une COPIE VERBATIM INCRÉMENTALE (option a — escrow symétrique) des fichiers
//! NOUVELLEMENT scellés qui ne sont pas encore chez le remote. Le daemon ne PRODUIT QU'UN PLAN (sans état, SANS
//! credential S3) : il émet des paires `(chemin local, clé objet)` ; c'est le SIDECAR qui exécute le `mc cp` réel
//! (octets copiés TELS QUELS -> les fichiers restent chiffrés age-SYMÉTRIQUE ; aucun re-wrap, aucun déchiffrement).
//!
//! DR / RESTAURATION : le tier froid restauré depuis l'escrow EXIGE la CLÉ DU TENANT du domaine Vault (la même clé
//! SQLCipher dont dérive l'AEAD cold via HKDF) — l'escrow ASYMÉTRIQUE (`PLUME_BACKUP_AGE_RECIPIENT`, clé publique
//! hors-cluster) NE couvre QUE la fenêtre HOT récente (le backup `age(zstd(sqlite))`). C'est COHÉRENT avec le hot :
//! le tier froid partage la posture at-rest du hot (« ne pas faire confiance au disque »), pas une couche d'escrow
//! distincte. Le plan cold est donc EXEMPT de `PLUME_BACKUP_REQUIRE_ASYMMETRIC` (cold est symétrique PAR CONCEPTION,
//! pas un repli dégradé — cf. la sous-commande dans main.rs).
//!
//! LE DAEMON NE SUPPRIME JAMAIS d'objet cold distant : l'immutabilité de l'archive est du ressort du LIFECYCLE MinIO
//! (ILM), hors périmètre daemon. Le plan n'émet QUE des fichiers À COPIER, jamais des suppressions.

use super::*;
use std::path::{Path, PathBuf};

/// Un item du plan de backup cold : le CHEMIN LOCAL du jour-file scellé + la CLÉ OBJET stable où le sidecar le copie
/// VERBATIM. `pub` (dans un type `pub(crate)`) -> lisible par la sous-commande `cold-backup-plan` (main.rs).
pub(crate) struct ColdBackupItem {
    pub local: PathBuf,
    pub key: String,
    /// `P10.34-t` — la ligne `cold_seal` qui désigne ce fichier (environnement, jour, séquence) et le condensé qu'elle
    /// porte (`None` : scellé avant le condensé). L'escrow local copie en vérifiant ce condensé et le note établi.
    pub(super) sceau: (String, i64, i64),
    pub(super) condense: Option<Condense>,
}

/// `P10.34-t` — CE QUE LE PLAN SAIT DU CONTENU, COMPTÉ ET DIT. Le plan juge une copie à l'abri par sa CLÉ ; depuis le
/// condensé, la ligne `cold_seal` dit aussi QUEL contenu a été scellé (`condense`) et quel contenu a une copie établie
/// à la destination (`escrow_condense`, écrit par l'escrow local après une copie vérifiée). Ce qui n'est pas « clé
/// présente, contenu établi » se dit ici, jamais en silence.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ContenuDuPlan {
    /// Fichiers scellés dans la rétention dont la ligne ne porte pas de condensé (scellés avant lui) : lus comme
    /// avant, liés au sceau par l'identité seule ; leur copie déjà à l'abri n'est ni rejugée ni recopiée.
    pub(crate) sceaux_sans_condense: usize,
    /// Clés présentes à la destination pour un fichier dont le condensé n'y est pas établi (jour rescellé avec un
    /// autre contenu, ou copie faite hors de l'escrow local) : jamais comptées à l'abri. La sous-commande du plan ne
    /// peut pas les juger (elle ne voit que des clés) et les dit ; l'escrow local les juge (condensé de la copie) et
    /// recopie celles qui ne portent pas le contenu scellé.
    pub(crate) copies_non_confirmees: usize,
    /// Fichiers mis de côté sous la racine froide (`paths::SUFFIXE_MIS_DE_COTE`) : un fichier sans ligne occupait le
    /// nom d'une publication. Jamais servis par une lecture (la passe de dédoublonnage les déchiffre seulement pour
    /// les comparer), jamais mis à l'abri ; le démon n'en retire que les doublons de contenu (`dedoublonnage`).
    pub(crate) mis_de_cote: usize,
    /// Fichiers mis de côté retirés par la passe de dédoublonnage depuis le plan précédent de ce processus, parce que
    /// leur contenu déchiffré était identique, octet pour octet, à celui d'un fichier mis de côté de plus petit rang
    /// ou du jour-file scellé (`dedoublonnage::relever_les_doublons_retires`) : le retrait ne laisse rien sur le
    /// disque, ce compte le dit.
    pub(crate) doublons_retires: usize,
}

impl ContenuDuPlan {
    /// Chaque fait, une phrase par fait, dans un ordre fixe.
    pub(crate) fn aveux(&self) -> Vec<String> {
        let mut aveux = Vec::new();
        if self.sceaux_sans_condense > 0 {
            aveux.push(format!(
                "{} jour-file(s) scellé(s) sans condensé : lu(s) comme avant, lié(s) au sceau par l'identité seule (scellé(s) avant le condensé du contenu)",
                self.sceaux_sans_condense
            ));
        }
        if self.copies_non_confirmees > 0 {
            aveux.push(format!(
                "{} copie(s) à l'abri non confirmée(s) pour ce contenu : la destination porte la clé, rien n'établit qu'elle porte le contenu scellé — non comptée(s) à l'abri",
                self.copies_non_confirmees
            ));
        }
        if self.mis_de_cote > 0 {
            aveux.push(format!(
                "{} fichier(s) froid(s) mis de côté (nom en `{SUFFIXE_MIS_DE_COTE}<n>`) : un fichier sans ligne cold_seal occupait le nom d'une publication — jamais servi(s) par une lecture ni mis à l'abri ; le démon n'en retire que les doublons de contenu, le reste est à examiner puis retirer par l'exploitant",
                self.mis_de_cote
            ));
        }
        if self.doublons_retires > 0 {
            aveux.push(format!(
                "{} doublon(s) retiré(s) depuis le plan précédent : un fichier mis de côté avait, déchiffré, le contenu octet pour octet d'un fichier mis de côté de plus petit rang ou du jour-file scellé — retiré, l'autre fichier reste",
                self.doublons_retires
            ));
        }
        aveux
    }
}

/// CE QUE LE PLAN N'A PAS PU ÉTABLIR, OU A ÉCARTÉ, COMPTÉ. Un plan vide n'est « rien à copier » que si cet état
/// est vide : sinon il dit pourquoi. Partagé par la sous-commande `cold-backup-plan` (main.rs) et l'escrow local
/// (`escrow_local.rs`), qui le recopie dans son rendu.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct EtatDuPlan {
    /// Index `cold_seal` présent mais NON LU (nature : le code SQLite, jamais le message) : aucun jour n'a pu être
    /// planifié, ce qui n'est PAS « rien à copier ».
    pub(crate) index_non_lu: Option<String>,
    /// Réglage de rétention illisible : le plan est COMPLET, non borné — aucune borne n'est fabriquée sur une
    /// valeur que l'admin n'a pas écrite, et une sauvegarde manquante est la panne qu'on veut le moins.
    pub(crate) retention_non_lue: bool,
    /// Fichiers scellés d'un jour EXPIRÉ (`Bande::dernier_jour_expire`) dont la ligne `cold_seal` est restée :
    /// écartés du plan, jamais copiés.
    pub(crate) expires_ecartes: usize,
    /// Lignes `cold_seal` présentes dont une colonne ne se décode pas : leur fichier n'est pas planifié.
    pub(crate) lignes_illisibles: usize,
}

impl EtatDuPlan {
    /// Chaque fait du plan qui n'est pas « tout lu, rien écarté », une phrase par fait, dans un ordre fixe.
    pub(crate) fn aveux(&self) -> Vec<String> {
        let mut aveux = Vec::new();
        if let Some(nature) = &self.index_non_lu {
            aveux.push(format!(
                "index cold_seal NON LU ({nature}) : aucun jour froid planifié — ce n'est pas « rien à copier », retenté au cycle suivant"
            ));
        }
        if self.retention_non_lue {
            aveux.push(
                "réglage de rétention `retention_days` illisible : plan COMPLET, aucune borne fabriquée — des jours au-delà de la rétention peuvent y figurer"
                    .to_string(),
            );
        }
        if self.expires_ecartes > 0 {
            aveux.push(format!(
                "{} fichier(s) froid(s) au-delà de la rétention écarté(s) du plan (ligne cold_seal gardée, fichier non retiré)",
                self.expires_ecartes
            ));
        }
        if self.lignes_illisibles > 0 {
            aveux.push(format!("{} ligne(s) cold_seal illisible(s) : leur(s) fichier(s) non planifié(s)", self.lignes_illisibles));
        }
        aveux
    }
}

/// CE QUE LE DISQUE OPPOSE À L'INDEX, COMPTÉ. L'index `cold_seal` est la seule autorité de la lecture froide : un
/// fichier n'est lu que sous une ligne qui dit son identité, son compte et sa fenêtre, et le déchiffrement sous la
/// clé du tenant puis la liaison d'identité tranchent. Un fichier présent sans ligne n'est donc jamais lu, et une
/// ligne sans fichier fait refuser la lecture qui la couvre ; ni l'un ni l'autre ne se disait. Le plan, qui juxtapose
/// déjà l'index et le disque à chaque cycle de sauvegarde, les compte (cas d'une base chaude restaurée d'une archive
/// plus ancienne que le dernier scellement, ou d'un arbre froid remis en place sans sa base).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct EcartsIndexDisque {
    /// Fichiers `<env>/<AAAA-MM-JJ>-<NNNN>.parquet` présents sous la racine froide sans ligne `cold_seal` LUE : ni
    /// lus, ni planifiés.
    pub(crate) fichiers_sans_sceau: usize,
    /// Lignes `cold_seal` dans la rétention dont le fichier local manque, qu'il soit déjà à l'abri ou non.
    pub(crate) sceaux_sans_fichier: usize,
    /// Relevé de la racine froide non fait (nature : le genre d'erreur d'E/S, ou le code SQLite quand l'index n'a pas
    /// pu être relu sous le verrou d'écriture) : les fichiers sans ligne ne sont pas comptés.
    pub(crate) releve_non_fait: Option<String>,
}

/// Aveu d'un relevé de la racine froide non fait.
pub(crate) const AVEU_RELEVE_FROID_NON_FAIT: &str =
    "relevé de la racine froide NON fait : les fichiers froids sans ligne cold_seal ne sont pas comptés";

impl EcartsIndexDisque {
    /// Chaque écart, une phrase par fait, dans un ordre fixe.
    pub(crate) fn aveux(&self) -> Vec<String> {
        let mut aveux = Vec::new();
        if self.sceaux_sans_fichier > 0 {
            aveux.push(format!(
                "{} jour-file(s) scellé(s) dans la rétention absent(s) du disque : une lecture froide qui le(s) couvre est refusée — à remettre depuis la destination de sauvegarde",
                self.sceaux_sans_fichier
            ));
        }
        if self.fichiers_sans_sceau > 0 {
            aveux.push(format!(
                "{} fichier(s) froid(s) présent(s) sans ligne cold_seal lue : jamais lu(s) ni mis à l'abri — sans ligne, rien ne lie un fichier à ce que ce démon a scellé",
                self.fichiers_sans_sceau
            ));
        }
        if let Some(nature) = &self.releve_non_fait {
            aveux.push(format!("{AVEU_RELEVE_FROID_NON_FAIT} ({nature})"));
        }
        aveux
    }
}

/// Le plan ET ce qu'il n'a pas pu établir.
#[derive(Default)]
pub(crate) struct PlanFroid {
    pub(crate) items: Vec<ColdBackupItem>,
    pub(crate) etat: EtatDuPlan,
    /// Ce que le disque oppose à l'index (`EcartsIndexDisque`).
    pub(crate) ecarts: EcartsIndexDisque,
    /// `P10.34-t` — ce que le plan sait du contenu (`ContenuDuPlan`).
    pub(crate) contenu: ContenuDuPlan,
    /// `P10.34-t` — les fichiers dont la clé est présente à la destination sans que le contenu scellé y soit établi
    /// (comptés dans `contenu.copies_non_confirmees`) : jamais émis par le plan ; l'escrow local les juge, un exécutant
    /// externe les établit par le condensé de l'objet (`confirmer_par_les_condenses_distants`).
    pub(super) a_confirmer: Vec<ColdBackupItem>,
}

impl PlanFroid {
    /// Code de sortie de la sous-commande `cold-backup-plan` : 1 quand l'index n'a pas été lu (un plan vide y
    /// serait pris pour « rien à copier » par qui lit la sortie standard), 0 sinon — rétention illisible
    /// comprise, le plan étant alors complet.
    pub(crate) fn code_de_sortie(&self) -> i32 {
        if self.etat.index_non_lu.is_some() { 1 } else { 0 }
    }

    /// `P10.34-t` — UN EXÉCUTANT EXTERNE ÉTABLIT LE CONTENU PAR LE CONDENSÉ DE L'OBJET. `cold-backup-plan` ne lit pas la
    /// destination : sans ce relevé, chaque copie présente d'un fichier scellé avec condensé resterait « non
    /// confirmée » à chaque cycle, un compte qui grandit avec l'archive. Une clé présente dont l'exécutant donne le
    /// SHA-256 de l'objet (`lire_les_cles_distantes`) égal au condensé du sceau sort de `a_confirmer` et du compte des
    /// copies non confirmées ; un autre condensé, ou aucun, la laisse non confirmée. Rien n'est écrit (le plan reste
    /// en lecture seule) : l'exécutant redonne les condensés à chaque cycle. Rend le nombre de copies établies.
    pub(crate) fn confirmer_par_les_condenses_distants(&mut self, condenses: &std::collections::HashMap<String, Condense>) -> usize {
        let avant = self.a_confirmer.len();
        self.a_confirmer.retain(|item| item.condense.is_none() || condenses.get(&item.key) != item.condense.as_ref());
        let etablies = avant - self.a_confirmer.len();
        self.contenu.copies_non_confirmees -= etablies;
        etablies
    }
}

/// `P10.34-t` — dit par `cold-backup-plan` après l'aveu des copies non confirmées : le geste qui les établit.
pub(crate) const MOYEN_D_ETABLIR_UNE_COPIE: &str =
    "une copie présente s'établit en donnant sur l'entrée, après sa clé et une tabulation, le SHA-256 hexadécimal de l'objet : égal au condensé du sceau, elle compte à l'abri";

/// `P10.34-t` — CE QUE L'EXÉCUTANT EXTERNE DIT DE LA DESTINATION, lu sur l'entrée de `cold-backup-plan`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ClesDistantes {
    /// Les clés déjà présentes à la destination.
    pub(crate) cles: std::collections::HashSet<String>,
    /// Le SHA-256 de l'objet, pour les clés dont l'exécutant le donne.
    pub(crate) condenses: std::collections::HashMap<String, Condense>,
    /// Lignes dont le second champ n'est pas un SHA-256 hexadécimal : la clé compte présente, sans condensé, et c'est dit.
    pub(crate) condenses_illisibles: usize,
}

/// `P10.34-t` — UNE CLÉ PAR LIGNE, suivie au besoin d'une tabulation et du SHA-256 de l'objet (64 caractères
/// hexadécimaux, casse indifférente). Une ligne sans tabulation est une clé seule (forme d'avant). Les blancs en bord
/// de champ sont retirés, les lignes vides ignorées.
pub(crate) fn lire_les_cles_distantes(lignes: impl IntoIterator<Item = String>) -> ClesDistantes {
    let mut lu = ClesDistantes::default();
    for ligne in lignes {
        let (cle, condense) = match ligne.split_once('\t') {
            Some((cle, c)) => (cle.trim(), Some(c.trim())),
            None => (ligne.trim(), None),
        };
        if cle.is_empty() {
            continue;
        }
        match condense.map(condense_hexadecimal) {
            Some(Some(c)) => {
                lu.condenses.insert(cle.to_string(), c);
            }
            Some(None) => lu.condenses_illisibles += 1,
            None => {}
        }
        lu.cles.insert(cle.to_string());
    }
    lu
}

fn condense_hexadecimal(s: &str) -> Option<Condense> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut c = [0u8; 32];
    for (i, o) in c.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(c)
}

/// PLAN de backup cold INCRÉMENTAL (fonction PURE, testable) : pour CHAQUE fichier scellé de `cold_seal`, dérive la
/// clé objet stable `cold/<tenant_prefix>/<env_id>/<YYYY-MM-DD>-<NNNN>.parquet` (le segment `<YYYY-MM-DD>-<NNNN>`
/// EST le basename on-disk de `file_path` : `ymd_from_day(day)` + `seq` zéro-paddé sur 4) et le chemin local
/// `file_path(cold_dir, env, day, seq)`.
///  - SKIP si `remote_keys` contient déjà la clé (déjà escrowé -> COPIE INCRÉMENTALE, jamais de re-upload) — sauf
///    `P10.34-t` : quand la ligne porte un condensé que la destination n'a pas établi (`escrow_condense`), la clé
///    présente n'est PAS comptée à l'abri ; le fichier va dans `a_confirmer`, compté et dit
///    (`ContenuDuPlan::copies_non_confirmees`), jamais émis par ce plan. Une ligne sans condensé (scellée avant lui)
///    garde le comportement d'avant et est comptée (`ContenuDuPlan::sceaux_sans_condense`) ;
///  - fichier local ABSENT -> jamais émis (aucun chemin fantôme) et COMPTÉ (`EcartsIndexDisque::sceaux_sans_fichier`),
///    que la clé soit déjà à l'abri ou non : la lecture froide qui couvre ce jour est refusée ici, et le dire est ce
///    qui montre une remise en place incomplète ;
///  - env_id non valide (anti-traversée, parité `expire_cold_days`) -> ignoré (un tel seal ne peut cartographier
///    aucun fichier légitime) ;
///  - JOUR EXPIRÉ -> écarté et COMPTÉ. L'expiration garde la ligne `cold_seal` d'un fichier qu'elle n'a pas pu
///    retirer ; sans borne ici, ce jour était planifié puis copié vers la destination de sauvegarde au-delà de sa
///    rétention. La borne est celle du vieillissement et du lecteur froid : rétention lue par
///    `retention_effective_lue`, `Bande::calculer` (politiques par index, rétention froide étendue),
///    `Bande::dernier_jour_expire` à l'instant `n` (l'appelant passe l'heure courante, comme la passe).
/// Rétention illisible : plan COMPLET et c'est dit (`EtatDuPlan::retention_non_lue`), jamais une borne fabriquée.
/// Index non lu : plan vide et c'est dit (`index_non_lu`) — sauf table `cold_seal` ABSENTE (tier froid jamais
/// allumé sur cette base : « rien à copier » y est un fait, établi par le schéma).
/// Index lu ou table absente : la racine froide est relevée, et chaque fichier de jour qu'aucune ligne lue ne
/// désigne, relu sous le verrou d'écriture (un fichier en cours de publication n'en est pas un), est compté
/// (`EcartsIndexDisque::fichiers_sans_sceau`) ; les fichiers mis de côté aussi (`ContenuDuPlan::mis_de_cote`), et les
/// doublons que la passe de dédoublonnage de ce processus a retirés depuis le plan précédent
/// (`ContenuDuPlan::doublons_retires`, relevés et remis à zéro ici ; un index non lu ne les relève pas) ; un relevé
/// qui échoue est dit.
/// Ordre DÉTERMINISTE `(env_id, day, seq)` (l'ordre SQL n'est pas garanti -> tri explicite). N'émet QUE des
/// fichiers À COPIER, JAMAIS de suppression (immutabilité = ILM MinIO, hors daemon). AUCUN accès S3/mc/disque
/// distant ni credential : le sidecar exécute le `mc cp` verbatim. Idempotent (invariant GFS) : rejouer le plan
/// avec les clés qu'il vient d'émettre AJOUTÉES à `remote_keys` -> plan VIDE.
pub(crate) fn cold_backup_plan(
    conn: &Connection,
    conf: &HashMap<String, String>,
    n: i64,
    cold_dir: &Path,
    tenant_prefix: &str,
    remote_keys: &std::collections::HashSet<String>,
) -> PlanFroid {
    let mut etat = EtatDuPlan::default();
    let mut contenu = ContenuDuPlan::default();
    let (mut seals, illisibles) = match sceaux_et_condenses(conn) {
        Ok(lus) => lus,
        Err(nature) => {
            if table_cold_seal_absente(conn) {
                // Tier froid jamais allumé sur cette base : aucun fichier scellé, c'est un fait — et tout fichier de
                // jour présent sous la racine est un fichier sans ligne.
                let mut ecarts = EcartsIndexDisque::default();
                releve_des_fichiers_sans_sceau(conn, cold_dir, &std::collections::HashSet::new(), &mut ecarts, &mut contenu.mis_de_cote);
                contenu.doublons_retires = relever_les_doublons_retires(cold_dir);
                return PlanFroid { ecarts, contenu, ..PlanFroid::default() };
            }
            etat.index_non_lu = Some(nature);
            return PlanFroid { etat, ..PlanFroid::default() };
        }
    };
    etat.lignes_illisibles = illisibles;
    let mut ecarts = EcartsIndexDisque::default();
    let places: Vec<(String, i64, i64)> = seals.iter().map(|s| (s.env_id.clone(), s.day, s.seq)).collect();
    let designes = fichiers_designes(cold_dir, &places);
    releve_des_fichiers_sans_sceau(conn, cold_dir, &designes, &mut ecarts, &mut contenu.mis_de_cote);
    contenu.doublons_retires = relever_les_doublons_retires(cold_dir);
    let bande = match retention_effective_lue(conn, conf, "retention_days") {
        Ok(rd) => Some(Bande::calculer(conn, conf, n, rd)),
        Err(_) => {
            etat.retention_non_lue = true;
            None
        }
    };
    let expire = |env_id: &str, day: i64| bande.as_ref().is_some_and(|b| day <= b.dernier_jour_expire(env_id, n));
    // Ordre DÉTERMINISTE (env_id, day, seq) — l'ordre de retour SQL n'est pas spécifié.
    seals.sort_by(|a, b| a.env_id.cmp(&b.env_id).then(a.day.cmp(&b.day)).then(a.seq.cmp(&b.seq)));
    let mut out = Vec::new();
    let mut a_confirmer = Vec::new();
    for SceauLu { env_id, day, seq, condense, escrow_condense } in seals {
        if !env_id_ok(&env_id) {
            continue; // anti-traversée (parité expire_cold_days) : ne cartographie aucun fichier légitime.
        }
        if expire(&env_id, day) {
            etat.expires_ecartes += 1;
            continue; // au-delà de la rétention de son index : ni planifié ni copié.
        }
        // `P10.34-t` — un fichier scellé avant le condensé est compté, que son fichier soit là ou non.
        if condense.is_none() {
            contenu.sceaux_sans_condense += 1;
        }
        // Le fichier local d'abord, que la clé soit déjà à l'abri ou non : absent, la lecture froide qui couvre ce
        // jour est refusée ici, et une copie à l'abri ne la rend pas lisible.
        let local = file_path(cold_dir, &env_id, day, seq);
        if !local.exists() {
            ecarts.sceaux_sans_fichier += 1;
            continue; // jamais d'émission fantôme d'un chemin inexistant.
        }
        // Le segment day-seq de la clé == basename on-disk EXACT (`file_path` : `<ymd>-<NNNN>.parquet`, seq %04).
        let key = format!("cold/{tenant_prefix}/{env_id}/{}-{:04}.parquet", ymd_from_day(day), seq);
        let deja = remote_keys.contains(&key);
        let item = ColdBackupItem { local, key, sceau: (env_id, day, seq), condense };
        if deja {
            // `P10.34-t` — la clé est là. Sans condensé scellé, rien à juger : déjà escrowé (copie INCRÉMENTALE, skip,
            // comme avant). Avec un condensé que la destination n'a pas établi : non confirmée, jamais « à l'abri ».
            if condense.is_some() && escrow_condense != condense {
                contenu.copies_non_confirmees += 1;
                a_confirmer.push(item);
            }
            continue;
        }
        out.push(item);
    }
    PlanFroid { items: out, etat, ecarts, contenu, a_confirmer }
}

/// Les chemins locaux que des lignes `cold_seal` lues désignent (environnement conforme seulement).
fn fichiers_designes(cold_dir: &Path, seals: &[(String, i64, i64)]) -> std::collections::HashSet<PathBuf> {
    seals.iter().filter(|(env, _, _)| env_id_ok(env)).map(|(env, day, seq)| file_path(cold_dir, env, *day, *seq)).collect()
}

/// RELÈVE la racine froide (`fichiers_sans_ligne_lue`), CONFIRME chaque fichier vu sans ligne sous le verrou
/// d'écriture (`confirmer_sous_le_verrou_d_ecriture`) et range l'issue : le compte, ou la nature d'un relevé non
/// fait (genre de l'erreur d'E/S, ou code SQLite ; jamais le chemin) — alors rien n'est compté.
fn releve_des_fichiers_sans_sceau(
    conn: &Connection,
    cold_dir: &Path,
    designes: &std::collections::HashSet<PathBuf>,
    ecarts: &mut EcartsIndexDisque,
    mis_de_cote: &mut usize,
) {
    match fichiers_sans_ligne_lue(cold_dir, designes) {
        Ok((candidats, cote)) => {
            *mis_de_cote = cote;
            if !candidats.is_empty() {
                match confirmer_sous_le_verrou_d_ecriture(conn, cold_dir, &candidats) {
                    Ok(n) => ecarts.fichiers_sans_sceau = n,
                    Err(nature) => ecarts.releve_non_fait = Some(nature),
                }
            }
        }
        Err(e) => ecarts.releve_non_fait = Some(format!("{:?}", e.kind())),
    }
}

/// UN FICHIER EN COURS DE PUBLICATION N'EST PAS UN FICHIER SANS LIGNE. L'écrivain renomme un fichier puis écrit sa
/// ligne dans une même transaction d'écriture (`writer::write_day_files`) ; le plan, lui, lit l'index puis parcourt
/// le disque sans verrou, et peut voir un fichier dont la ligne n'est pas encore écrite. Chaque fichier vu sans
/// ligne est donc relu ici, après le parcours, sous le verrou d'écriture de la base (`BEGIN IMMEDIATE`, attente
/// bornée par celle de la connexion) : une publication en cours s'achève avant, et sa ligne est lue. Rien n'est
/// écrit (`ROLLBACK`). Verrou non pris, ou index non relu : `Err` (code SQLite), le relevé n'est pas fait. Table
/// absente à la relecture : aucune ligne, chaque fichier compte.
fn confirmer_sous_le_verrou_d_ecriture(conn: &Connection, cold_dir: &Path, candidats: &[PathBuf]) -> Result<usize, String> {
    conn.execute_batch("BEGIN IMMEDIATE").map_err(|e| nature_de_l_echec_sur_l_index(&e))?;
    let relus = all_sealed_files(conn);
    let absente = relus.is_err() && table_cold_seal_absente(conn);
    let _ = conn.execute_batch("ROLLBACK");
    let designes = match relus {
        Ok(lus) => fichiers_designes(cold_dir, &lus.seals),
        Err(_) if absente => std::collections::HashSet::new(),
        Err(nature) => return Err(nature),
    };
    Ok(candidats.iter().filter(|p| !designes.contains(*p)).count())
}

/// Chaque fichier régulier `*.parquet` d'un sous-répertoire d'environnement conforme (`env_id_ok`, le seul que le
/// démon crée) qu'aucune ligne lue ne désigne. Un temporaire d'écriture (`….parquet.tmp`) n'est pas un fichier de
/// jour, un fichier mis de côté (`….parquet.mis-de-cote-<n>`, `P10.34-t`) non plus : il est compté à part (second
/// terme rendu). Racine absente : aucun, c'est un fait. Un répertoire existant qu'on ne peut pas lister, ou une
/// entrée illisible : `Err`, le relevé n'est pas fait.
fn fichiers_sans_ligne_lue(cold_dir: &Path, designes: &std::collections::HashSet<PathBuf>) -> std::io::Result<(Vec<PathBuf>, usize)> {
    let mut candidats = Vec::new();
    let mut mis_de_cote = 0usize;
    if !cold_dir.exists() {
        return Ok((candidats, mis_de_cote));
    }
    for entree in std::fs::read_dir(cold_dir)? {
        let entree = entree?;
        if !entree.file_type()?.is_dir() || !env_id_ok(&entree.file_name().to_string_lossy()) {
            continue;
        }
        for f in std::fs::read_dir(entree.path())? {
            let f = f?;
            let p = f.path();
            if !f.file_type()?.is_file() {
                continue;
            }
            if est_un_nom_mis_de_cote(&f.file_name().to_string_lossy()) {
                mis_de_cote += 1;
            } else if p.extension().is_some_and(|x| x == "parquet") && !designes.contains(&p) {
                candidats.push(p);
            }
        }
    }
    Ok((candidats, mis_de_cote))
}

/// Ce que l'index `cold_seal` dit de l'histoire froide SOUS une frontière chaud/froid, bornée par la rétention.
/// Consommé par la couverture déclarée de la barre de recherche (`handlers/search.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HistoireFroideSousLaFrontiere {
    /// Aucun jour froid à déclarer : table `cold_seal` absente (tier froid jamais allumé), aucune ligne sous la
    /// frontière, ou seulement des lignes de jours EXPIRÉS (gardées par un retrait de fichier refusé).
    Aucune,
    /// Au moins un jour sous la frontière ET dans la rétention de son index.
    Presente,
    /// Des jours sous la frontière, réglage de rétention illisible : NON bornés (aucune borne fabriquée), et
    /// l'appelant le dit.
    PresenteRetentionNonLue,
    /// Index présent mais NON LU (nature : le code SQLite, jamais le message).
    IndexNonLu(String),
    /// Aucun jour retenu parmi les lignes lues, mais des lignes dont une colonne ne se décode pas : leur jour
    /// n'est pas établi, « aucune histoire » ne l'est donc pas non plus.
    LignesIllisibles(usize),
}

/// L'HISTOIRE FROIDE SOUS LA FRONTIÈRE `boundary` (ts), BORNÉE COMME LE VIEILLISSEMENT. Même lecture que le plan
/// d'escrow (`all_sealed_files`), même borne : rétention lue par `retention_effective_lue`, `Bande::calculer`
/// (politiques par index, rétention froide étendue), un jour n'est retenu que s'il est STRICTEMENT après
/// `Bande::dernier_jour_expire` de son index à l'instant `n` (l'appelant passe l'instant de sa frontière). Un jour
/// expiré dont la ligne `cold_seal` est restée n'est donc pas « de l'histoire plus ancienne » : le lecteur froid ne
/// le sert pas et l'expiration le retirera.
/// Rétention illisible : les jours sous la frontière comptent tous (côté prudent), et c'est rendu
/// (`PresenteRetentionNonLue`). Index non lu : `IndexNonLu`, sauf table ABSENTE (`Aucune`, établi par le schéma).
/// Aucune écriture, aucun énoncé neuf : la lecture est celle de `all_sealed_files`.
pub(crate) fn histoire_froide_sous_la_frontiere(
    conn: &Connection,
    conf: &HashMap<String, String>,
    n: i64,
    boundary: i64,
) -> HistoireFroideSousLaFrontiere {
    let lus = match all_sealed_files(conn) {
        Ok(lus) => lus,
        Err(nature) => {
            if table_cold_seal_absente(conn) {
                return HistoireFroideSousLaFrontiere::Aucune; // tier froid jamais allumé : aucun jour scellé.
            }
            return HistoireFroideSousLaFrontiere::IndexNonLu(nature);
        }
    };
    let jour_frontiere = boundary.div_euclid(SECS_PER_DAY);
    let sous: Vec<(String, i64)> = lus.seals.into_iter().filter(|(_, day, _)| *day < jour_frontiere).map(|(env, day, _)| (env, day)).collect();
    if !sous.is_empty() {
        match retention_effective_lue(conn, conf, "retention_days") {
            Ok(rd) => {
                let bande = Bande::calculer(conn, conf, n, rd);
                if sous.iter().any(|(env, day)| *day > bande.dernier_jour_expire(env, n)) {
                    return HistoireFroideSousLaFrontiere::Presente;
                }
            }
            Err(_) => return HistoireFroideSousLaFrontiere::PresenteRetentionNonLue,
        }
    }
    if lus.illisibles > 0 {
        return HistoireFroideSousLaFrontiere::LignesIllisibles(lus.illisibles);
    }
    HistoireFroideSousLaFrontiere::Aucune
}

/// LA TABLE `cold_seal` EST-ELLE ABSENTE ? Lu sur le SCHÉMA (`PRAGMA table_info`, aucune donnée du tenant), et
/// seulement après une lecture ratée de l'index : absente, le tier froid n'a jamais tourné sur cette base et
/// « rien à copier » est vrai ; présente, ou schéma lui-même illisible, la lecture ratée reste un aveu.
fn table_cold_seal_absente(conn: &Connection) -> bool {
    let mut colonnes = 0usize;
    let lu = conn.pragma(None, "table_info", "cold_seal", |_| {
        colonnes += 1;
        Ok(())
    });
    lu.is_ok() && colonnes == 0
}
