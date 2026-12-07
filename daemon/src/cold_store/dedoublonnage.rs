//! cold_store::dedoublonnage — `P10.34-t` : LES FICHIERS MIS DE CÔTÉ D'UN JOUR SONT DÉDOUBLONNÉS PAR LEUR CONTENU
//! DÉCHIFFRÉ, HORS DU VERROU DE L'ÉCRIVAIN ET HORS DE TOUTE TRANSACTION.
//!
//! D'OÙ VIENNENT LES DOUBLONS. La publication d'un jour-file met de côté, sans jamais l'écraser, un fichier qu'aucune
//! ligne `cold_seal` ne désigne au nom final (`writer::mettre_de_cote_un_fichier_sans_ligne`). Un arrêt du démon entre
//! le renommage de publication et la ligne en laisse un à chaque arrêt, le plus souvent du MÊME clair que le jour-file
//! scellé ensuite, puisque le chaud n'a pas changé. Deux chiffrements du même clair diffèrent à l'octet (sel et nonce
//! aléatoires) : seul le clair se compare.
//!
//! QUAND LA PASSE TOURNE. `writer::write_day_files` l'appelle pour le jour qu'il écrit, après sa dernière publication
//! — chaque transaction de publication validée, le verrou de l'écrivain relâché — et avant la fin de la phase
//! d'écriture. Elle ne prend le verrou de l'écrivain que le temps de relire les lignes du jour (le condensé de chaque
//! jour-file), jamais pendant un déchiffrement, et n'ouvre aucune transaction : un fichier mis de côté n'a pas de ligne
//! et aucune lecture ne le sert. Rien n'attend donc pendant une comparaison : ni l'ingestion, ni les lectures servies
//! par l'écrivain, ni la sonde de vivacité.
//!
//! LA RÈGLE, pour chaque jour-file du jour qui a des fichiers mis de côté — relevés UNE fois au début de la passe
//! (`paths::mises_de_cote_du_jour` : fichiers réguliers au nom exact `<jour-file>.mis-de-cote-<n>`), pris par rang
//! croissant :
//!  1. un fichier mis de côté est comparé, par rang croissant, à ceux de plus petit rang qui restent ; égal à l'un
//!     d'eux, il est retiré et celui de PLUS PETIT RANG reste ;
//!  2. chaque fichier mis de côté qui reste est comparé au jour-file SCELLÉ, si une ligne le désigne et que le
//!     condensé de ce fichier, calculé sur le descripteur qui sert ensuite à le déchiffrer, égale celui de la ligne ;
//!     égal, il est retiré et le jour-file scellé reste. Le jour-file scellé n'est jamais retiré, renommé ni écrit par
//!     la passe ; un nom final sans ligne, scellé sans condensé ou au condensé discordant n'est jamais un fichier à
//!     garder (rien n'est comparé à lui).
//! Après une passe sans doute, il reste donc un fichier mis de côté par contenu distinct de celui du jour-file scellé,
//! et aucun quand tous ont son contenu.
//!
//! LE RETRAIT N'A LIEU QUE SI TOUT EST ÉTABLI (`retirer_si_tout_est_etabli`) : la comparaison des deux clairs est menée
//! jusqu'à la fin des deux et égale (`crypto::memes_clairs_octet_pour_octet`) ; le fichier gardé est synchronisé, par
//! son descripteur ; l'identité (périphérique, inœud, taille, ctime à la nanoseconde) du fichier à retirer et celle du
//! fichier gardé, relues par leur chemin juste avant le retrait, égalent celles relevées par `fstat` sur les
//! descripteurs mêmes qui ont servi à les déchiffrer. Puis le fichier est retiré, le retrait dit au journal `[cold]`
//! avec le nom gardé et compté pour le plan d'escrow suivant (`relever_les_doublons_retires`), et le répertoire est
//! synchronisé. LE DOUTE GARDE, sans exception : relevé refusé, fichier non ouvert ou illisible, autre clé, facteur
//! scrypt au-dessus du plafond, flux coupé, autre longueur, un octet différent, lien, fichier non régulier, nom qui
//! commence seulement comme un nom de mise de côté, synchronisation du fichier gardé refusée, identité changée ou non
//! relue. Un fichier apparu pendant la passe n'est pas relevé : il attend la passe suivante.
//!
//! CE QU'ELLE DÉCHIFFRE, CE QU'ELLE COÛTE. Chaque comparaison ouvre les deux fichiers (une dérivation de clé scrypt
//! chacun) et les déchiffre en flux, un tampon de `TAMPON_DE_COMPARAISON` de chaque côté, jusqu'au premier écart, en
//! entier quand ils sont égaux. Pour un jour-file qui a k fichiers mis de côté : au plus k(k-1)/2 comparaisons à
//! l'étape 1 et au plus k à l'étape 2, et le jour-file scellé est lu une fois de plus pour son condensé. Un jour sans
//! fichier mis de côté ne coûte qu'un relevé du répertoire de son environnement.
//!
//! UN ARRÊT DU DÉMON PENDANT LA PASSE NE PERD RIEN. Avant le retrait, les deux fichiers sont là ; le fichier gardé est
//! synchronisé avant le retrait, et une coupure avant la synchronisation du répertoire peut seulement faire revenir le
//! fichier retiré : les deux fichiers ou un seul, jamais aucun. La fin de la phase d'écriture n'étant pas validée, la
//! reprise du jour rejoue l'écrivain, donc cette passe, qui finit le travail.

use super::*;
use std::fs::File;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// `P10.34-t` — LA PASSE DE DÉDOUBLONNAGE DES FICHIERS MIS DE CÔTÉ DU JOUR `(env_id, day)` sous `cold_dir` (règle,
/// moment et coût : en tête du module). Ne rend rien : elle ne fait que retirer des doublons établis, et un doute
/// garde ; ce qu'elle retire est dit au journal `[cold]` et compté pour le plan d'escrow suivant.
pub(super) fn dedoublonner_les_mises_de_cote_du_jour(db: &Arc<Mutex<Connection>>, cold_dir: &Path, env_id: &str, day: i64, pass: &str) {
    let par_jour_file = match mises_de_cote_du_jour(cold_dir, env_id, day) {
        Ok(releve) => releve,
        Err(e) => {
            dire(cold_dir, format!("[cold] {env_id}/{} : fichiers mis de côté non relevés ({:?}) — aucun comparé ni retiré", ymd_from_day(day), e.kind()));
            return;
        }
    };
    if par_jour_file.is_empty() {
        return;
    }
    for (seq, cotes) in par_jour_file {
        let lieu = Lieu { cold_dir, env_id, day, seq };
        let restent = etape_entre_fichiers_mis_de_cote(&lieu, cotes, pass);
        if !restent.is_empty() {
            etape_contre_le_jour_file_scelle(db, &lieu, &restent, pass);
        }
    }
}

/// Le jour-file dont on dédoublonne les fichiers mis de côté.
struct Lieu<'a> {
    cold_dir: &'a Path,
    env_id: &'a str,
    day: i64,
    seq: i64,
}

impl Lieu<'_> {
    fn entete(&self) -> String {
        format!("[cold] {}/{} seq {}", self.env_id, ymd_from_day(self.day), self.seq)
    }
}

/// Un fichier ouvert pour une comparaison : son chemin, le descripteur qui sert à le déchiffrer, et l'identité relevée
/// par `fstat` sur ce descripteur à l'ouverture.
struct Ouvert {
    chemin: PathBuf,
    fichier: File,
    identite: Identite,
}

/// Ce qui identifie un fichier sur le disque entre la comparaison et le retrait. Une écriture sur place change la
/// ctime ; un remplacement par renommage change l'inœud.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Identite {
    peripherique: u64,
    inoeud: u64,
    taille: u64,
    ctime_s: i64,
    ctime_ns: i64,
}

impl Identite {
    fn de(md: &std::fs::Metadata) -> Self {
        Identite { peripherique: md.dev(), inoeud: md.ino(), taille: md.size(), ctime_s: md.ctime(), ctime_ns: md.ctime_nsec() }
    }
}

/// Ouvre `chemin` pour le déchiffrer : jamais à travers un lien (`O_NOFOLLOW`), sans attendre un tube
/// (`O_NONBLOCK`), et seulement un fichier régulier d'après `fstat`. Tout le reste : `None`, le fichier n'est ni
/// comparé ni retiré.
fn ouvrir(chemin: &Path) -> Option<Ouvert> {
    let fichier = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(chemin).ok()?;
    let md = fichier.metadata().ok()?;
    if !md.file_type().is_file() {
        return None;
    }
    Some(Ouvert { chemin: chemin.to_path_buf(), fichier, identite: Identite::de(&md) })
}

fn nom_de(chemin: &Path) -> String {
    chemin.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// ÉTAPE 1 — entre les fichiers mis de côté d'un jour-file, par rang croissant : un fichier égal à un fichier de plus
/// petit rang qui reste est retiré. Rend ceux qui restent sur le disque, par rang croissant (un doublon dont le retrait
/// n'a pas été établi en fait partie).
fn etape_entre_fichiers_mis_de_cote(lieu: &Lieu<'_>, cotes: Vec<(u32, PathBuf)>, pass: &str) -> Vec<Ouvert> {
    let mut restent: Vec<Ouvert> = Vec::new();
    for (_rang, chemin) in cotes {
        let Some(candidat) = ouvrir(&chemin) else {
            continue;
        };
        let egal = restent
            .iter()
            .position(|garde| memes_clairs_octet_pour_octet(&garde.chemin, &garde.fichier, &candidat.chemin, &candidat.fichier, pass) == Ok(true));
        let retire = match egal {
            Some(i) => retirer_si_tout_est_etabli(lieu, &candidat, &restent[i]),
            None => false,
        };
        if !retire {
            restent.push(candidat);
        }
    }
    restent
}

/// ÉTAPE 2 — chaque fichier mis de côté qui reste, contre le jour-file scellé : égal, il est retiré. Le jour-file
/// n'est un fichier à garder que si une ligne le désigne et que son condensé, calculé sur le descripteur ouvert ici,
/// égale celui de la ligne. La ligne est relue sous le verrou de l'écrivain, relâché avant tout déchiffrement.
fn etape_contre_le_jour_file_scelle(db: &Arc<Mutex<Connection>>, lieu: &Lieu<'_>, restent: &[Ouvert], pass: &str) {
    let condense_scelle = {
        let conn = db.lock();
        match seals_du_jour(&conn, lieu.env_id, lieu.day) {
            Ok(seals) => seals.into_iter().find(|s| s.seq == lieu.seq).and_then(|s| s.condense),
            Err(_) => None,
        }
    };
    let Some(condense_scelle) = condense_scelle else {
        return;
    };
    let Some(scelle) = ouvrir(&file_path(lieu.cold_dir, lieu.env_id, lieu.day, lieu.seq)) else {
        return;
    };
    if condense_d_un_descripteur(&scelle.fichier).ok() != Some(condense_scelle) {
        return;
    }
    for candidat in restent {
        if memes_clairs_octet_pour_octet(&scelle.chemin, &scelle.fichier, &candidat.chemin, &candidat.fichier, pass) == Ok(true) {
            retirer_si_tout_est_etabli(lieu, candidat, &scelle);
        }
    }
}

/// Les gestes du retrait, dans l'ordre. En test, un crochet est appelé avant chacun (`crochet_de_la_passe`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Geste {
    SynchronisationDuGarde,
    RelectureDesIdentites,
    Retrait,
    SynchronisationDuRepertoire,
}

/// Joue `geste` : en test, le crochet passe d'abord, et une erreur qu'il rend tient lieu du résultat du geste.
fn jouer(geste: Geste, retire: &Path, garde: &Path, faire: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
    #[cfg(test)]
    crochet_de_la_passe::appeler(geste, retire, garde)?;
    #[cfg(not(test))]
    let _ = (geste, retire, garde);
    faire()
}

/// LE RETRAIT D'UN DOUBLON ÉTABLI : `retire` vient d'être trouvé égal à `garde` par une comparaison menée jusqu'au bout.
/// Rend `true` si `retire` a été retiré. Synchronisation du fichier gardé refusée, identité changée ou non relue,
/// retrait refusé : les deux fichiers restent, c'est dit au journal, rien n'est compté. Synchronisation du répertoire
/// refusée après le retrait : le retrait est compté et dit, avec sa durabilité non établie (une coupure peut faire
/// revenir le fichier, qu'une passe suivante retire de nouveau).
fn retirer_si_tout_est_etabli(lieu: &Lieu<'_>, retire: &Ouvert, garde: &Ouvert) -> bool {
    let (nom_retire, nom_garde) = (nom_de(&retire.chemin), nom_de(&garde.chemin));
    let gardes = || -> std::io::Result<()> {
        jouer(Geste::SynchronisationDuGarde, &retire.chemin, &garde.chemin, || garde.fichier.sync_all())?;
        jouer(Geste::RelectureDesIdentites, &retire.chemin, &garde.chemin, || {
            let relue = |chemin: &Path| std::fs::symlink_metadata(chemin).map(|md| Identite::de(&md));
            if relue(&retire.chemin)? == retire.identite && relue(&garde.chemin)? == garde.identite {
                Ok(())
            } else {
                Err(std::io::Error::other("identité changée depuis la comparaison"))
            }
        })?;
        jouer(Geste::Retrait, &retire.chemin, &garde.chemin, || std::fs::remove_file(&retire.chemin))
    };
    if let Err(e) = gardes() {
        dire(
            lieu.cold_dir,
            format!("{} : `{nom_retire}` a, déchiffré, le contenu de `{nom_garde}`, mais le retrait n'est pas établi ({e}) — les deux restent", lieu.entete()),
        );
        return false;
    }
    noter_un_doublon_retire(lieu.cold_dir);
    dire(
        lieu.cold_dir,
        format!(
            "{} : `{nom_retire}`, mis de côté, a, déchiffré, le contenu octet pour octet de `{nom_garde}` — DOUBLON RETIRÉ, `{nom_garde}` reste",
            lieu.entete()
        ),
    );
    let repertoire = day_dir(lieu.cold_dir, lieu.env_id);
    if let Err(e) = jouer(Geste::SynchronisationDuRepertoire, &retire.chemin, &garde.chemin, || {
        File::open(&repertoire)?.sync_all()
    }) {
        dire(
            lieu.cold_dir,
            format!(
                "{} : synchronisation du répertoire refusée après le retrait de `{nom_retire}` ({e}) — durabilité du retrait non établie : une coupure peut le faire revenir, la passe suivante le retire de nouveau",
                lieu.entete()
            ),
        );
    }
    true
}

/// Une ligne du journal `[cold]` de la passe ; en test, gardée aussi pour les témoins sous sa racine froide.
fn dire(cold_dir: &Path, ligne: String) {
    eprintln!("{ligne}");
    #[cfg(test)]
    journal_des_temoins::noter(cold_dir, ligne);
    #[cfg(not(test))]
    let _ = cold_dir;
}

/// `P10.34-t` — LES DOUBLONS RETIRÉS DEPUIS LE DERNIER PLAN D'ESCROW DE CE PROCESSUS, PAR RACINE FROIDE. Le retrait ne
/// laisse rien sur le disque : ce compte est ce qui permet au plan (`cold_backup_plan`) de le dire. Relevé et remis à
/// zéro par le plan ; un plan joué par un autre processus (la sous-commande `cold-backup-plan`) ne le voit pas, le
/// journal `[cold]` du démon dit chaque retrait.
fn registre_des_doublons_retires() -> &'static parking_lot::Mutex<HashMap<PathBuf, usize>> {
    static REGISTRE: std::sync::OnceLock<parking_lot::Mutex<HashMap<PathBuf, usize>>> = std::sync::OnceLock::new();
    REGISTRE.get_or_init(Default::default)
}

fn noter_un_doublon_retire(cold_dir: &Path) {
    *registre_des_doublons_retires().lock().entry(cold_dir.to_path_buf()).or_insert(0) += 1;
}

/// Le nombre de doublons retirés sous `cold_dir` depuis le relevé précédent, remis à zéro.
pub(super) fn relever_les_doublons_retires(cold_dir: &Path) -> usize {
    registre_des_doublons_retires().lock().remove(cold_dir).unwrap_or(0)
}

/// `P10.34-t` — LE CROCHET DES TÉMOINS de la passe, appelé avant chaque geste du retrait avec le fichier à retirer et le
/// fichier gardé : un témoin y change un fichier, y simule un arrêt (panique), ou rend une erreur qui tient lieu du
/// résultat du geste. N'existe qu'en test.
#[cfg(test)]
pub(crate) mod crochet_de_la_passe {
    use super::Geste;
    use std::path::Path;

    pub(crate) type Crochet = Box<dyn FnMut(Geste, &Path, &Path) -> std::io::Result<()>>;

    thread_local! {
        pub(crate) static AVANT_CHAQUE_GESTE: std::cell::RefCell<Option<Crochet>> = const { std::cell::RefCell::new(None) };
    }

    pub(super) fn appeler(geste: Geste, retire: &Path, garde: &Path) -> std::io::Result<()> {
        AVANT_CHAQUE_GESTE.with(|h| match h.borrow_mut().as_mut() {
            Some(f) => f(geste, retire, garde),
            None => Ok(()),
        })
    }
}

/// `P10.34-t` — LES LIGNES DU JOURNAL DE LA PASSE, gardées pour les témoins par racine froide, telles qu'écrites sur la
/// sortie d'erreur. N'existe qu'en test.
#[cfg(test)]
pub(crate) mod journal_des_temoins {
    use std::path::{Path, PathBuf};

    fn lignes() -> &'static parking_lot::Mutex<Vec<(PathBuf, String)>> {
        static LIGNES: std::sync::OnceLock<parking_lot::Mutex<Vec<(PathBuf, String)>>> = std::sync::OnceLock::new();
        LIGNES.get_or_init(Default::default)
    }

    pub(super) fn noter(cold_dir: &Path, ligne: String) {
        lignes().lock().push((cold_dir.to_path_buf(), ligne));
    }

    /// Les lignes écrites sous `cold_dir`, dans l'ordre.
    pub(crate) fn sous(cold_dir: &Path) -> Vec<String> {
        lignes().lock().iter().filter(|(c, _)| c == cold_dir).map(|(_, l)| l.clone()).collect()
    }
}
