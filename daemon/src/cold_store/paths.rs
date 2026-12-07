//! cold_store::paths — dérivation de chemins on-disk : jour UTC <-> `YYYY-MM-DD`, layout `<env>/<day>-<NNNN>.parquet`,
//! et la RACINE COLD PAR-TENANT.
//!
//! LAYOUT FICHIER (#18 P2b) : `<racine cold>/<env_id>/<YYYY-MM-DD>-<NNNN>.parquet`. `seq` zéro-paddé sur 4
//! chiffres -> tri lexicographique == tri `seq`. `env_id` est VALIDÉ (env_id_ok) par l'appelant AVANT d'atteindre
//! ici -> aucun composant de chemin arbitraire (anti-traversée).
//!
//! RACINE COLD PAR-TENANT (FIX #2) : dérivée du `db_path` DU TENANT (jamais du `PLUME_COLD_DIR` global partagé)
//! -> tenants disjoints même à `env_id='prod'` commun. Mode 0 / tenant default = `<parent PLUME_DB>/cold` (ou
//! `PLUME_COLD_DIR`), inchangé.

use super::*;
use std::path::{Path, PathBuf};

/// `YYYY-MM-DD` (UTC) depuis un INDEX de jour (jours depuis l'epoch). Algorithme civil-from-days de Howard
/// Hinnant (pas de dépendance date/chrono) — exact pour toute la plage utile.
pub(super) fn ymd_from_day(day: i64) -> String {
    // z = jours depuis 1970-01-01 ; on décale l'ère pour que le 1er mars soit le début d'année.
    let z = day + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Répertoire des fichiers cold d'un env_id sous la racine cold. `env_id` est VALIDÉ (env_id_ok) par l'appelant
/// AVANT d'atteindre ici -> aucun composant de chemin arbitraire (anti-traversée).
pub(super) fn day_dir(cold_dir: &Path, env_id: &str) -> PathBuf {
    cold_dir.join(env_id)
}

/// Chemin d'UN FICHIER cold `<env_id>/<YYYY-MM-DD>-<NNNN>.parquet` (#18 P2b : jour splitté en fichiers séquencés).
/// `seq` zéro-paddé sur 4 chiffres (0000..) -> tri lexicographique == tri `seq` (jusqu'à 9999 fichiers/jour, très
/// au-delà de tout jour réaliste : à `COLD_FILE_MAX_ROWS`~256K lignes/fichier c'est >2,5 G lignes/jour). `env_id`
/// est VALIDÉ par l'appelant (anti-traversée). Le `seq` est un entier interne (jamais d'entrée utilisateur).
pub(super) fn file_path(cold_dir: &Path, env_id: &str, day: i64, seq: i64) -> PathBuf {
    day_dir(cold_dir, env_id).join(format!("{}-{:04}.parquet", ymd_from_day(day), seq))
}

/// `P10.34-t` — LE SUFFIXE D'UN FICHIER MIS DE CÔTÉ, écrit UNE fois. Quand l'écrivain va publier un jour-file et
/// que le nom final porte déjà un fichier qu'AUCUNE ligne `cold_seal` ne désigne (base chaude restaurée d'une
/// archive plus ancienne, arbre froid remis depuis la destination de sauvegarde), ce fichier n'est pas écrasé : il
/// est renommé, dans le même répertoire, en `<nom du jour-file>.mis-de-cote-<n>`. Ce nom ne finit pas par
/// `.parquet` : le relevé des fichiers sans ligne et le plan d'escrow ne le prennent jamais pour un jour, et aucun
/// lecteur ne l'ouvre (une lecture ne vise qu'un chemin bâti par `file_path` depuis une ligne) ; seule la passe de
/// dédoublonnage le déchiffre, pour le comparer aux autres fichiers du même jour-file (`dedoublonnage`).
pub(super) const SUFFIXE_MIS_DE_COTE: &str = ".mis-de-cote-";

/// Le `n`-ième nom de mise de côté d'un jour-file (`n` part de 0 ; l'écrivain prend le premier nom libre, jamais un
/// nom déjà porté : une mise de côté n'en écrase pas une autre).
pub(super) fn chemin_mis_de_cote(jour_file: &Path, n: u32) -> PathBuf {
    let nom = jour_file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    jour_file.with_file_name(format!("{nom}{SUFFIXE_MIS_DE_COTE}{n}"))
}

/// Ce nom d'entrée est-il celui d'un fichier mis de côté (`<AAAA-MM-JJ>-<NNNN>.parquet.mis-de-cote-<n>`) ?
pub(super) fn est_un_nom_mis_de_cote(nom: &str) -> bool {
    match nom.split_once(SUFFIXE_MIS_DE_COTE) {
        Some((jour_file, n)) => jour_file.ends_with(".parquet") && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// `P10.34-t` — LES FICHIERS MIS DE CÔTÉ D'UN JOUR, PAR JOUR-FILE : pour chaque `seq`, les `(rang, chemin)` des
/// entrées RÉGULIÈRES du répertoire de l'environnement dont le nom est EXACTEMENT `chemin_mis_de_cote` d'un jour-file
/// de ce jour (`rang_de_mise_de_cote`), triées par rang croissant — le rang NUMÉRIQUE, pas l'ordre des noms : `-10`
/// vient après `-9`. Un lien, un répertoire ou tout fichier non régulier sous un tel nom n'en est pas un, ni un nom qui
/// commence seulement comme lui. Un répertoire non listé, une entrée ou un type d'entrée illisible rendent `Err` : le
/// relevé n'est jamais rendu partiel.
pub(super) fn mises_de_cote_du_jour(cold_dir: &Path, env_id: &str, day: i64) -> std::io::Result<std::collections::BTreeMap<i64, Vec<(u32, PathBuf)>>> {
    let mut par_jour_file: std::collections::BTreeMap<i64, Vec<(u32, PathBuf)>> = std::collections::BTreeMap::new();
    // Chaque entrée est LUE ou le relevé échoue (`?`) ; la sélection qui suit ne retient que les noms de mise de côté
    // de ce jour : un autre nom n'est pas un fichier mis de côté, ce n'est pas une entrée perdue.
    let entrees = std::fs::read_dir(day_dir(cold_dir, env_id))?.collect::<std::io::Result<Vec<_>>>()?;
    let nommees = entrees.into_iter().filter_map(|e| rang_de_mise_de_cote(cold_dir, env_id, day, &e.file_name()).map(|r| (e, r)));
    for (entree, (seq, rang)) in nommees {
        if entree.file_type()?.is_file() {
            par_jour_file.entry(seq).or_default().push((rang, entree.path()));
        }
    }
    for cotes in par_jour_file.values_mut() {
        cotes.sort_by_key(|(rang, _)| *rang);
    }
    Ok(par_jour_file)
}

/// `(seq, rang)` si `nom` est, à l'octet, `chemin_mis_de_cote(file_path(cold_dir, env_id, day, seq), rang)` : un rang
/// écrit autrement (zéro de tête, signe), un autre jour ou un suffixe de plus ne sont pas des noms de mise de côté.
fn rang_de_mise_de_cote(cold_dir: &Path, env_id: &str, day: i64, nom: &std::ffi::OsStr) -> Option<(i64, u32)> {
    let texte = nom.to_str()?;
    if !est_un_nom_mis_de_cote(texte) {
        return None;
    }
    let (jour_file, rang) = texte.split_once(SUFFIXE_MIS_DE_COTE)?;
    let seq: i64 = jour_file.strip_prefix(&format!("{}-", ymd_from_day(day)))?.strip_suffix(".parquet")?.parse().ok()?;
    let rang: u32 = rang.parse().ok()?;
    let attendu = chemin_mis_de_cote(&file_path(cold_dir, env_id, day, seq), rang);
    (attendu.file_name() == Some(nom)).then_some((seq, rang))
}

/// RACINE COLD PAR-TENANT (FIX #2) — DÉRIVÉE du `db_path` du tenant, JAMAIS du `PLUME_COLD_DIR` global (qui
/// est un config PROCESS partagé -> tous les tenants, `env_id='prod'` par défaut, écriraient le MÊME fichier).
///  - TENANT DEFAULT / MODE 0 (`db_path` vide OU == PLUME_DB) : comportement HISTORIQUE EXACT — `PLUME_COLD_DIR`
///    si posé, sinon `<parent de PLUME_DB>/cold`. (mode 0 byte-identique + fixtures de test inchangées.)
///  - AUTRE TENANT : `<db_path>.cold` — sibling du fichier base du tenant, CLÉ PAR LE CHEMIN COMPLET unique du
///    tenant. Deux tenants ont des `db_path` DISTINCTS (garantie control-plane : le db_path EST le stockage du
///    tenant) -> racines cold DISJOINTES par construction, quelle que soit la valeur d'`env_id`. On IGNORE
///    délibérément `PLUME_COLD_DIR` ici (jamais de racine partagée -> jamais de collision inter-tenant).
// `pub(crate)` : consommé par la sous-commande `cold-backup-plan` (main.rs) pour résoudre la racine cold à
// scanner — MÊME dérivation que l'aging (source unique, jamais de divergence de chemin entre écriture et backup).
pub(crate) fn cold_root(conf: &HashMap<String, String>, db_path: &str) -> PathBuf {
    let default_db = cfg(conf, "PLUME_DB", "/var/lib/plume/db/plume.db");
    let is_default = db_path.trim().is_empty() || db_path == default_db;
    if is_default {
        let dir = cfg(conf, "PLUME_COLD_DIR", "");
        if !dir.trim().is_empty() {
            PathBuf::from(dir.trim())
        } else {
            Path::new(&default_db).parent().unwrap_or_else(|| Path::new(".")).join("cold")
        }
    } else {
        PathBuf::from(format!("{db_path}.cold"))
    }
}
